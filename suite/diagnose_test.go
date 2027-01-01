package suite

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func diagnosisRoot(tb testing.TB) string {
	tb.Helper()
	home := tb.TempDir()
	tb.Setenv("GATEWORK_DATA_HOME", home)
	tb.Setenv("GATEWORK_CONFIG_HOME", tb.TempDir())
	tb.Setenv("GATEWORK_ENVIRONMENT", "wrong")
	return bootstrap.VersionedDir(home)
}

func publishStation(ctx context.Context, t *testing.T, root, id, ap string, at time.Time) store.Member {
	t.Helper()
	m := stationMember(id, ap, at)
	if err := store.Publish(ctx, root, "lab", store.Collection{ID: id, Module: "wireless", Started: at, Finished: at, Devices: []store.Member{m}}); err != nil {
		t.Fatal(err)
	}
	return m
}

func stationMember(id, ap string, at time.Time) store.Member {
	dev := device.Device{ID: "ac1", Platform: "h3c_wireless", Mgmt: netip.MustParseAddr("192.0.2.2"), Site: "hq"}
	raw := `display wlan client verbose
Total number of clients: 1
 MAC address   : 0200-5e10-0001
 IPv4 address  : 192.0.2.10
 Username      : hidden-user
 AP ID         : 3
 AP name       : ` + ap + `
 Radio ID      : 1
 SSID          : Corp
 VLAN ID       : 100
<AC-1>
`
	auth := `display dot1x connection
Total connections: 1
User MAC address : 0200-5e10-0001
AP name : ` + ap + `
Username : hidden-user
Authorization VLAN : 120
<AC-1>
`
	m := store.Member{Device: dev, Receipt: cache.Receipt{Device: dev, Source: cache.SourceCollected, Stored: true}, Capture: capture.Capture{Host: dev.Mgmt}}
	for _, r := range []struct {
		dim evidence.Dimension
		raw string
	}{{"clients", raw}, {"dot1x_sessions", auth}} {
		command, _, _ := strings.Cut(r.raw, "\n")
		o := capture.Output{Command: command, Raw: r.raw, RecordedAt: at}
		m.Capture.Outputs = append(m.Capture.Outputs, o)
		m.Receipt.Dimensions = append(m.Receipt.Dimensions, cache.DimensionReceipt{Dimension: r.dim, Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at, Commands: []cache.CommandReceipt{{Command: o.Command, Digest: o.Digest(), ObservedAt: at, Source: cache.SourceCollected}}})
	}
	key := m.Receipt.DeviceKey()
	m.Locations = []store.Location{{DeviceKey: key, ObservationID: store.ObservationID(id, key, 0), Subject: "192.0.2.10", Kind: "wireless_association", Location: ap, ObservedAt: at}}
	byMAC := m.Locations[0]
	byMAC.Subject = "02:00:5e:10:00:01"
	m.Locations = append(m.Locations, byMAC)
	return m
}

func TestDiagnosePinned(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	m := publishStation(t.Context(), t, root, "w1", "AP-HQ", at)
	m.Locations = nil
	configAt := at.Add(-10 * time.Minute)
	output := capture.Output{Command: "running-config", Raw: "sanitized fixture", RecordedAt: configAt}
	m.Capture.Outputs = []capture.Output{output}
	m.Receipt.Dimensions = []cache.DimensionReceipt{{Dimension: "configuration", Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: configAt, Commands: []cache.CommandReceipt{{Command: output.Command, Digest: output.Digest(), ObservedAt: configAt, Source: cache.SourceCollected}}}}
	c := store.Collection{ID: "b1", Module: "baseline", Started: configAt, Finished: configAt, Devices: []store.Member{m}}
	if err := store.Publish(t.Context(), root, "lab", c); err != nil {
		t.Fatal(err)
	}
	key := m.Receipt.DeviceKey()
	o := assess.Observation{DeviceKey: key, Subject: "device", ObservationID: store.ObservationID(c.ID, key, 0), ObservedAt: configAt, Policy: "v1", Rule: "nac.domain", Status: "fail"}
	if err := store.PublishEvaluation(t.Context(), root, "lab", c.ID, nil, []assess.Observation{o}); err != nil {
		t.Fatal(err)
	}
	q := DiagnoseRequest{Target: "192.0.2.10", Environment: "lab", Collections: []string{"wireless=w1", "baseline=b1"}}
	got, err := Diagnose(t.Context(), q)
	if err != nil || !slices.Contains(got.Gaps, "wireless.vlan_conflict") || got.Status != "findings" || len(got.Collections) != 2 || !slices.Contains(got.Evidence, o.ObservationID) {
		t.Fatalf("%+v %v", got, err)
	}
	publishStation(t.Context(), t, root, "w2", "AP-New", at.Add(time.Minute))
	again, err := Diagnose(t.Context(), q)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("changed after unrelated publication: %+v %v", again, err)
	}
	op := diagnoseOperation()
	reg, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	in := input{"target": q.Target, "collection": q.Collections, "environment": "lab"}
	doc, err := reg.Call(t.Context(), op.ID, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(doc)
	if err != nil || strings.Contains(string(data), "hidden-user") || !strings.Contains(string(data), "AP-HQ") || strings.Contains(string(data), "AP-New") {
		t.Fatal("unexpected public diagnosis", err)
	}
	in["collect"] = true
	if _, err := reg.Call(t.Context(), op.ID, in, operator.Grants{"collect": true}); err == nil {
		t.Fatal("read operation accepted online I/O")
	}
	// Replay ignores wall-clock age, but the configuration must still
	// describe the selected access event within the environment's TTL.
	settings := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "netops.yml")
	if err := os.WriteFile(settings, []byte("environments:\n  lab: {inventory: lab.yml, config_ttl: 9m, runtime_ttl: 2h}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expired, err := Diagnose(t.Context(), q)
	if err != nil || !slices.Contains(expired.Gaps, "baseline.time_unverified") || slices.Contains(expired.Evidence, o.ObservationID) {
		t.Fatal(expired, err)
	}
	q.Collections = []string{"wireless=unknown"}
	missing, err := Diagnose(t.Context(), q)
	if err != nil || len(missing.Collections) > 0 || !slices.Contains(missing.Gaps, "wireless.collection_unavailable") {
		t.Fatal(missing, err)
	}
}

func TestRefreshDiagnosisRetainsPinnedSources(t *testing.T) {
	root := diagnosisRoot(t)
	ctx := t.Context()
	at := time.Now().UTC()
	req := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", Select: []string{"site=hq"}}
	empty, err := Diagnose(ctx, req)
	if err != nil || len(empty.Collections) != 0 || len(empty.refreshDomains()) != 3 {
		t.Fatal(empty, err)
	}
	publishStation(t.Context(), t, root, "first", "AP-1", at)
	previous := Diagnosis{Environment: "lab", Target: req.Target, Collections: []store.Run{{Module: "wireless", ID: "first"}, {Module: "swtele", ID: "old"}}, Gaps: []string{"swtele.stale_evidence", "wireless.multiple_associations"}}
	calls := 0
	got, err := refreshDiagnosis(ctx, req, previous, func(ctx context.Context, r DiagnoseRequest, mod string) (string, error) {
		calls++
		if mod != "swtele" || !slices.Equal(r.Select, req.Select) {
			t.Fatal(mod, r)
		}
		publishStation(ctx, t, root, "racing", "AP-NEW", at.Add(time.Minute))
		return "", errors.New("raw protocol failure")
	})
	if err != nil || calls != 1 || len(got.Collections) != 1 || got.Collections[0].ID != "first" || !slices.Contains(got.Gaps, "swtele.collection_failed") {
		t.Fatal(got, err)
	}
	req.Collections = []string{"wireless=first"}
	if _, err := refreshDiagnosis(ctx, req, previous, nil); err == nil {
		t.Fatal("refresh of historical request accepted")
	}
}

func TestDiagnosisRefreshContracts(t *testing.T) {
	sel, err := device.ParseSelection(allManagementAddresses(), []string{"site=qa"})
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.22", "2001:db8::1"} {
		d := device.Device{Mgmt: netip.MustParseAddr(ip)}
		if !sel.Match(d) {
			t.Error("full inventory omitted", ip)
		}
		d.Site = "qa"
		if sel.Match(d) {
			t.Error("exclusion ignored", ip)
		}
	}

	for _, mod := range diagnosisDomains("192.0.2.2") {
		id := diagnosticAction(mod)
		op, err := lookup(followUpOperations(), id)
		if err != nil || op.Effect != "collect" {
			t.Fatal(id, op.Effect, err)
		}
		args := input{"environment": "lab", "select": []string{"site=hq"}, "exclude": []string{"role=lab"}, "max-age": "0s"}
		if mod == "swtele" {
			delete(args, "max-age")
		}
		if _, err := operator.NextAction(op, args); err != nil {
			t.Fatal(id, err)
		}
	}
}

func TestCompareFrozenEvaluations(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Now().UTC()
	for i, id := range []string{"w1", "w2"} {
		ts := at.Add(time.Duration(i) * time.Minute)
		m := publishStation(t.Context(), t, root, id, "AP-1", ts)
		key := m.Receipt.DeviceKey()
		o := assess.Observation{Rule: "client.health", Subject: "station:1", DeviceKey: key, Policy: "p1", ObservedAt: ts, Status: "fail", ObservationID: store.ObservationID(id, key, 0)}
		rows := []assess.Observation{o}
		if i == 0 {
			o.Subject = "station:2"
			rows = append(rows, o)
		} else {
			rows[0].Status = "pass"
		}
		if err := store.PublishEvaluation(t.Context(), root, "lab", id, nil, rows); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Compare(t.Context(), "lab", "wireless", "w1", "w2")
	if err != nil || len(got.Changes) != 2 || got.Changes[0].State != "resolved" || got.Changes[1].Reason != "object_unobserved" || got.document()["status"] != "partial" {
		t.Fatal(got, err)
	}
	if _, err := Compare(t.Context(), "lab", "baseline", "w1", "w2"); !errors.Is(err, store.ErrReplayUnavailable) {
		t.Fatal(err)
	}
}

func TestDiagnosticAgeByDomain(t *testing.T) {
	t.Parallel()
	profile := &bootstrap.Environment{ConfigTTL: time.Hour, RuntimeTTL: 5 * time.Minute}
	current := newDiagnosisTiming(profile, false)
	at := current.asOf.Add(-time.Hour)
	if !current.stale("wireless", at) || current.stale("baseline", at) || !current.stale("baseline", at.Add(-time.Nanosecond)) {
		t.Fatal("incorrect configuration or runtime expiration boundary")
	}
	if newDiagnosisTiming(profile, true).stale("wireless", at) {
		t.Fatal("historical query applied wall-clock age")
	}
}

func TestNewPublicationStillChecksAge(t *testing.T) {
	root := diagnosisRoot(t)
	req := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10"}
	previous := Diagnosis{Target: req.Target, Environment: req.Environment, Collections: []store.Run{{Module: "wireless", ID: "w1"}}, Gaps: []string{"wireless.incomplete_controller_scope"}}
	old := time.Now().Add(-48 * time.Hour).UTC()
	publishStation(t.Context(), t, root, "w1", "AP1", old)
	got, err := refreshDiagnosis(t.Context(), req, previous, func(ctx context.Context, _ DiagnoseRequest, mod string) (string, error) {
		if mod != "wireless" {
			t.Fatal(mod)
		}
		publishStation(ctx, t, root, "w2", "AP2", old.Add(time.Minute))
		return "w2", nil
	})
	if err != nil || len(got.Collections) != 1 || got.Collections[0].ID != "w2" || !slices.Contains(got.Gaps, "wireless.stale_evidence") {
		t.Fatal(got, err)
	}
	req.Collections = []string{"wireless=w1"}
	replay, err := Diagnose(t.Context(), req)
	if err != nil || len(replay.Collections) != 1 || replay.Collections[0].ID != "w1" || slices.Contains(replay.Gaps, "wireless.stale_evidence") {
		t.Fatal(replay, err)
	}
}

func TestPolicyScopeAndVLAN(t *testing.T) {
	t.Parallel()
	name, _ := assess.NewSubject("interface", "Eth1/1").MarshalText()
	rule := assess.Observation{Rule: "nac.ports", Subject: string(name)}
	if !relevantPolicy(rule, "Eth1/1") || relevantPolicy(rule, "Eth1/2") || relevantPolicy(rule, "") {
		t.Fatal("attached policy to wrong interface")
	}
}

func TestDiagnosisCrossDomainReplay(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	publishStation(t.Context(), t, root, "w1", "AP-1", at)
	d := device.Device{ID: "sw1", Name: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.8")}
	for _, source := range []struct {
		module, command, raw string
		dimension            evidence.Dimension
	}{
		{"swtele", "show mac address-table", "* 100 0200.5e10.0001 dynamic 0 F F Eth1/7\n", "mac"},
		{"fabric", "show running-config", "hostname leaf\ninterface Ethernet1/7\n  switchport\n", "configuration"},
		{"baseline", "running-config", "sanitized", "configuration"},
	} {
		rc := cache.Receipt{Device: d, Source: cache.SourceStored, Stored: true}
		o := capture.Output{Command: source.command, Raw: source.raw, RecordedAt: at}
		rc.Dimensions = []cache.DimensionReceipt{{
			Dimension: source.dimension, Status: evidence.StatusComplete, Source: rc.Source, ObservedAt: at,
			Commands: []cache.CommandReceipt{{Command: o.Command, Digest: o.Digest(), ObservedAt: at, Source: rc.Source}},
		}}
		m := store.Member{Device: d, Receipt: rc, Capture: capture.Capture{Host: d.Mgmt, DeviceKey: rc.DeviceKey(), Outputs: []capture.Output{o}}}
		if err := store.Publish(t.Context(), root, "lab", store.Collection{ID: source.module + "1", Module: source.module, Started: at, Finished: at, Devices: []store.Member{m}}); err != nil {
			t.Fatal(err)
		}
	}
	q := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", To: "198.51.100.9", Collections: []string{"baseline=baseline1", "swtele=swtele1", "wireless=w1", "fabric=fabric1"}}
	result, err := Diagnose(t.Context(), q)
	if err != nil || len(result.Collections) != 4 || !slices.Contains(result.Gaps, "baseline.assessment_unavailable") || !slices.Contains(result.Gaps, "wireless.uplink_unverified") {
		t.Fatalf("got %+v, err %v", result, err)
	}
	for _, step := range result.Steps {
		if step.Kind == "ap_uplink" {
			t.Fatal("incomplete forwarding evidence cannot prove AP attachment")
		}
	}
	data, err := json.Marshal(result)
	if err != nil || strings.Contains(string(data), "hidden-user") || strings.Contains(string(data), "hostname leaf") {
		t.Fatal("raw evidence in diagnosis", err)
	}
	op := pathOperation()
	doc, err := op.Invoke(t.Context(), input{"environment": "lab", "source": q.Target, "destination": q.To, "collection": []string{"wireless=w1"}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(doc)
	if err != nil || strings.Contains(string(wire), "hidden-user") {
		t.Fatal("login identity in path", err)
	}
}

func TestConcurrentStationsDoNotSelectAnUplink(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Now().UTC()
	m := publishStation(t.Context(), t, root, "first", "AP-1", at)
	for i := range m.Locations {
		m.Locations[i].ObservationID = store.ObservationID("overlap", m.Receipt.DeviceKey(), 0)
	}
	other := m.Locations[1]
	other.Location = "AP-2"
	m.Locations = append(m.Locations, other)
	if err := store.Publish(t.Context(), root, "lab", store.Collection{Module: "wireless", ID: "overlap", Started: at, Finished: at, Devices: []store.Member{m}}); err != nil {
		t.Fatal(err)
	}
	got, err := Diagnose(t.Context(), DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", Collections: []string{"wireless=overlap"}})
	if err != nil || !slices.Contains(got.Gaps, "wireless.ambiguous_association") || slices.Contains(got.Gaps, "wireless.vlan_conflict") {
		t.Fatalf("ambiguous attachment %+v %v", got, err)
	}
}

func TestSuiteRejectsMisplacedDatabase(t *testing.T) {
	root := diagnosisRoot(t)
	publishStation(t.Context(), t, root, "w1", "hidden-ap", time.Now())
	if err := os.Rename(filepath.Join(root, "lab.sqlite"), filepath.Join(root, "other.sqlite")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id string
		in input
	}{
		{"netops.diagnose", input{"target": "192.0.2.10"}},
		{"netops.check", input{}},
		{"netops.locate", input{"target": "192.0.2.10"}},
		{"netops.path", input{"source": "192.0.2.10", "destination": "192.0.2.20"}},
	} {
		op, err := lookup(ForEnvironment("other", ""), tc.id)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := op.Invoke(t.Context(), tc.in)
		if !errors.Is(err, store.ErrReplayUnavailable) || doc != nil {
			t.Errorf("%s did not reject an unrelated private environment: %v", tc.id, err)
		}
	}
}

func TestConfigurationWitness(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Now().UTC()
	m := publishStation(t.Context(), t, root, "station", "ap", at)
	m.Locations = nil
	o := capture.Output{Command: "running-config", Raw: "config", RecordedAt: at}
	m.Capture.Outputs = []capture.Output{o}
	m.Receipt.Dimensions = []cache.DimensionReceipt{{Dimension: "configuration", Source: cache.SourceCollected, Status: evidence.StatusPartial, ObservedAt: at, Commands: []cache.CommandReceipt{{Source: cache.SourceCollected, Command: o.Command, Digest: o.Digest(), ObservedAt: at}}}}
	key := m.Receipt.DeviceKey()
	c := store.Collection{ID: "partial", Module: "baseline", Started: at, Finished: at, Devices: []store.Member{m}, Findings: []store.Finding{{DeviceKey: key, Rule: "text.comware.sentinel_private", Status: "fail", Severity: "high"}}}
	if err := store.Publish(t.Context(), root, "lab", c); err != nil {
		t.Fatal(err)
	}
	d := Diagnosis{Environment: "lab", Status: "ok"}
	verified, err := d.verifiedConfigurations(t.Context(), filepath.Join(root, "lab.sqlite"), c.ID, []assess.Observation{{DeviceKey: key}}, pathRequest{})
	if err != nil || !verified[key].IsZero() || !slices.Contains(d.Gaps, "baseline.receipt_unverified") {
		t.Errorf("accepted partial dimension or lost reason %v %v", d.Gaps, err)
	}
	doc, err := check(t.Context(), input{"environment": "lab", "collection": "partial"})
	b, marshalErr := json.Marshal(doc)
	if err != nil || marshalErr != nil || strings.Contains(string(b), "sentinel_private") || !strings.Contains(string(b), "custom") {
		t.Error("unprojected custom rule", err, marshalErr)
	}
	for id, raw := range map[string]string{"blank": "  \n", "broken": "\xff"} {
		m.Capture.Outputs[0].Raw = raw
		m.Receipt.Dimensions[0].Status = evidence.StatusComplete
		m.Receipt.Dimensions[0].Commands[0].Digest = m.Capture.Outputs[0].Digest()
		c.ID = id
		if err := store.Publish(t.Context(), root, "lab", c); err != nil {
			t.Fatal(err)
		}
		d.Gaps = nil
		verified, err := d.verifiedConfigurations(t.Context(), filepath.Join(root, "lab.sqlite"), c.ID, []assess.Observation{{DeviceKey: key}}, pathRequest{})
		if err != nil || !verified[key].IsZero() || !slices.Contains(d.Gaps, "baseline.invalid_configuration") {
			t.Errorf("accepted %s configuration or lost reason %v %v", id, d.Gaps, err)
		}
	}
}

func TestScopedDiagnosticActions(t *testing.T) {
	d := Diagnosis{Environment: "lab", Status: "partial", Gaps: []string{"swtele.collection_unavailable"}}
	for _, tc := range []struct {
		req   DiagnoseRequest
		count int
	}{
		{DiagnoseRequest{}, 0},
		{DiagnoseRequest{Exclude: []string{"role=lab"}}, 0},
		{DiagnoseRequest{Select: []string{"site=hq"}}, 1},
		{DiagnoseRequest{Select: []string{"site=hq"}, Collections: []string{"swtele=past"}}, 0},
	} {
		actions := d.document(tc.req)["next_actions"].([]input)
		if len(actions) != tc.count {
			t.Fatalf("unexpected suggestions %v", actions)
		}
		for _, a := range actions {
			args := a["arguments"].(input)
			if !slices.Contains(a["cli"].([]string), "--select=site=hq") || args["environment"] != "lab" || a["operation"] != "swtele.collect.preview" || args["max-age"] != "0s" || args["native-only"] != true || !slices.Contains(a["cli"].([]string), "--dry-run") || !slices.Equal(args["select"].([]string), tc.req.Select) {
				t.Fatal("inconsistent collection", args)
			}
		}
	}
}

func TestObjectPolicyScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rule, kind, key string
		want            bool
	}{
		{"nac.ports", "interface", "Ethernet1/2", true},
		{"nac.ports", "interface", "Ethernet1/20", false},
		{"nac.domain", "binding", "dot1x Ethernet1/2", true},
		{"nac.domain", "binding", "mac Eth1/3", false},
		{"nac.domain", "binding", "mac global", true},
		{"nac.domain", "binding", "dot1x wlan service-template staff", false},
		{"aaa.login", "aaa", "default", true},
		{"aaa.login", "unknown", "default", false},
		{"ntp.servers", "aaa", "default", false},
	} {
		name, err := assess.NewSubject(tc.kind, tc.key).MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		o := assess.Observation{Rule: tc.rule, Subject: string(name)}
		if relevantPolicy(o, "Eth1/2") != tc.want {
			t.Errorf("wrong scope for %s %s", tc.rule, name)
		}
	}
}

func TestAssessmentFollowUp(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"unsupported", "not_applicable", "waived", "disabled", "pass", "fail"} {
		if needsAssessment(s) {
			t.Errorf("unexpected collection for %s", s)
		}
	}
	for _, s := range []string{"", "incomplete", "insufficient_evidence", "unverified", "failed"} {
		if !needsAssessment(s) {
			t.Errorf("missing evidence ignored for %s", s)
		}
	}
}

func TestExplicitPolicyStatesDoNotTriggerDiagnosisCollection(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Now().UTC()
	m := publishStation(t.Context(), t, root, "policy-source", "AP-HQ", at)
	m.Locations = nil
	output := capture.Output{Command: "running-config", Raw: "sanitized fixture", RecordedAt: at}
	m.Capture.Outputs = []capture.Output{output}
	m.Receipt.Dimensions = []cache.DimensionReceipt{{Dimension: "configuration", Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at, Commands: []cache.CommandReceipt{{Command: output.Command, Digest: output.Digest(), ObservedAt: at, Source: cache.SourceCollected}}}}
	key := m.Receipt.DeviceKey()
	for _, status := range []string{"unsupported", "disabled", "not_applicable", "waived", "incomplete", "pass", "fail"} {
		c := store.Collection{ID: "policy-" + status, Module: "baseline", Started: at, Finished: at, Devices: []store.Member{m}}
		if err := store.Publish(t.Context(), root, "lab", c); err != nil {
			t.Fatal(err)
		}
		o := assess.Observation{DeviceKey: key, Subject: "device", ObservationID: store.ObservationID(c.ID, key, 0), ObservedAt: at, Policy: "formal", Rule: "nac.domain", Status: status}
		if err := store.PublishEvaluation(t.Context(), root, "lab", c.ID, nil, []assess.Observation{o}); err != nil {
			t.Fatal(err)
		}
		d := Diagnosis{Environment: "lab", Status: "ok"}
		ref := store.Run{Module: c.Module, ID: c.ID}
		if err := d.checkBaseline(t.Context(), filepath.Join(root, "lab.sqlite"), ref, map[string]endpointDevice{key: {at: at}}, pathRequest{}, time.Hour); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(d.refreshDomains(), "baseline") != (status == "incomplete") {
			t.Errorf("status %s: unexpected refresh domains %v for %v", status, d.refreshDomains(), d.Gaps)
		}
		if status != "pass" && status != "fail" && (d.Status != "partial" || len(d.Steps) != 0) {
			t.Errorf("status %s counted as applicable: %+v", status, d)
		}
	}
}
