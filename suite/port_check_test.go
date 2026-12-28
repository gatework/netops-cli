package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	native "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

type portSample struct {
	id, module, command, raw string
	dimension                evidence.Dimension
	at                       time.Time
}

func (s portSample) collection() store.Collection {
	dev := device.Device{
		ID: "sw", Name: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_ios", Vendor: "ios",
	}
	out := capture.Output{
		Command: s.command, Raw: s.raw, RecordedAt: s.at, CollectionID: s.id, Identity: cache.IdentityMatched,
	}
	cmd := cache.CommandReceipt{
		Command: out.Command, Digest: out.Digest(), ObservedAt: s.at, Source: cache.SourceCollected,
		CollectionID: s.id, Identity: cache.IdentityMatched,
	}
	dim := cache.DimensionReceipt{
		Dimension: s.dimension, Status: evidence.StatusComplete, Source: cache.SourceCollected,
		Identity: cache.IdentityMatched, ObservedAt: s.at, Commands: []cache.CommandReceipt{cmd},
	}
	r := cache.Receipt{
		Device: dev, Source: cache.SourceCollected, Identity: cache.IdentityMatched, LastAttempt: s.at,
		Stored: true, BatchStored: true, Dimensions: []cache.DimensionReceipt{dim},
	}
	m := store.Member{
		Device: dev, Receipt: r,
		Capture: capture.Capture{Host: dev.Mgmt, DeviceKey: r.DeviceKey(), Outputs: []capture.Output{out}},
	}
	return store.Collection{ID: s.id, Module: s.module, Started: s.at, Finished: s.at, Devices: []store.Member{m}}
}

func portConfiguration(at time.Time, admin string) store.Collection {
	return portSample{
		id: "b1", module: "baseline", command: "running-config", dimension: "configuration", at: at,
		raw: "hostname sw\n!\ninterface GigabitEthernet1/0/1\n description PRIVATE_SENTINEL\n" +
			" switchport mode access\n " + admin + "\n!\nend\n",
	}.collection()
}

func portTelemetry(at time.Time, id, state string) store.Collection {
	return portSample{
		id: id, module: "swtele", command: "show interfaces", dimension: "interfaces", at: at,
		raw: "GigabitEthernet1/0/1 is " + state + "\n" +
			"  1 packets input, 50 bytes, 0 no buffer\n  9 packets output, 90 bytes, 0 underruns\n",
	}.collection()
}

func publishPortSamples(tb testing.TB, batches ...store.Collection) input {
	tb.Helper()
	root := diagnosisRoot(tb)
	for _, batch := range batches {
		if err := store.Publish(tb.Context(), root, "lab", batch); err != nil {
			tb.Fatal(err)
		}
	}
	return input{
		"environment": "lab", "port": "Gi1/0/1", "device_key": batches[0].Devices[0].Receipt.DeviceKey(),
		"configuration_id": "b1", "runtime_id": "s1",
	}
}

const (
	portUp   = "up, line protocol is up"
	portDown = "down, line protocol is down"
	portShut = "administratively down, line protocol is down"
)

type portDocument struct {
	Operation string
	Status    string
	Evidence  []string
	Issues    []struct {
		Code         string
		CollectionID string `json:"collection_id"`
		DeviceKey    string `json:"device_key"`
	}
	Result portCheck
}

func callPortCheck(t *testing.T, args input) portDocument {
	t.Helper()
	op := portSpec.operation()
	reg, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Call(t.Context(), op.ID, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"PRIVATE_SENTINEL", "hostname sw", "packets input", "192.0.2.1"} {
		if bytes.Contains(wire, []byte(private)) {
			t.Fatal("port response included private evidence")
		}
	}
	var got portDocument
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	r := got.Result
	if got.Operation != op.ID || r.Environment != "lab" || r.DeviceKey != args["device_key"] ||
		(args["current"] == true && r.Selection != "current") ||
		(args["current"] != true && (r.Selection != "pinned" || r.ConfigurationID != args["configuration_id"] || r.RuntimeID != args["runtime_id"])) {
		t.Fatalf("wrong source binding %s", wire)
	}
	if r.ServiceRecovery != "not_verified" {
		t.Fatalf("service recovery inferred from interface state %s", wire)
	}
	return got
}

func TestPortCheckPinned(t *testing.T) {
	for _, tc := range []struct {
		name, configured, state, status, comparison, link, next string
	}{
		{"up", "no shutdown", portUp, "ok", "consistent", "link_up", "verify_service_separately"},
		{"link down", "no shutdown", portDown, "ok", "consistent", "link_down", "check_peer_and_port_role"},
		{"disabled", "shutdown", portShut, "ok", "consistent", "administratively_down", "verify_service_separately"},
		{"unexpected disable", "no shutdown", portShut, "findings", "mismatch", "administratively_down", "review_admin_state"},
		{"unexpected enable", "shutdown", portUp, "findings", "mismatch", "link_up", "review_admin_state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now().UTC().Add(-time.Minute)
			args := publishPortSamples(t, portConfiguration(at, tc.configured), portTelemetry(at, "s1", tc.state))
			got := callPortCheck(t, args)
			r := got.Result
			if got.Status != tc.status || len(got.Issues) != 0 || r.AdminComparison != tc.comparison ||
				r.LinkObservation != tc.link || r.NextStep != tc.next {
				t.Fatalf("unexpected port assessment %+v", got)
			}
			configID := store.ObservationID("b1", r.DeviceKey, 0)
			runtimeID := store.ObservationID("s1", r.DeviceKey, 0)
			if r.Configuration == nil || r.Runtime == nil || r.Configuration.ObservationID != configID ||
				!slices.Equal(r.Runtime.ObservationIDs, []string{runtimeID}) ||
				!slices.Equal(got.Evidence, []string{configID, runtimeID}) {
				t.Fatalf("wrong evidence %+v", got)
			}
			if r.Configuration.Line != 3 || r.Configuration.ShutdownLine != 6 || r.Configuration.ObjectKey == "" {
				t.Fatalf("missing configuration reference %+v", r.Configuration)
			}
		})
	}
}

func TestPortCheckGaps(t *testing.T) {
	for _, tc := range []struct {
		name, gap, id             string
		configDelta, runtimeDelta time.Duration
		source                    cache.Source
	}{
		{name: "missing runtime", gap: "swtele.member_unavailable", id: "missing"},
		{name: "stale config", configDelta: -48 * time.Hour, gap: "baseline.stale_evidence", id: "b1"},
		{name: "stale runtime", runtimeDelta: -48 * time.Hour, gap: "swtele.stale_evidence", id: "s1"},
		{name: "future", runtimeDelta: time.Hour, gap: "swtele.time_unverified", id: "s1"},
		{name: "skew", configDelta: -joinWindow - time.Second, gap: "observation_time_skew"},
		{name: "cached", source: cache.SourceReused, gap: "swtele.independent_observation_required", id: "s1"},
		{name: "fallback", source: cache.SourceFallback, gap: "swtele.independent_observation_required", id: "s1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now().UTC().Add(-time.Minute)
			// The two states disagree. Insufficient evidence must suppress a mismatch.
			cfg := portConfiguration(at.Add(tc.configDelta), "shutdown")
			run := portTelemetry(at.Add(tc.runtimeDelta), "s1", portUp)
			if tc.source != "" {
				receipt := &run.Devices[0].Receipt
				receipt.Source = tc.source
				receipt.Dimensions[0].Source = tc.source
				receipt.Dimensions[0].Commands[0].Source = tc.source
			}
			args := publishPortSamples(t, cfg, run)
			if tc.id == "missing" {
				args["runtime_id"] = tc.id
			}
			got := callPortCheck(t, args)
			r := got.Result
			wantStep := "select_fresh_runtime_batch"
			switch tc.name {
			case "skew":
				wantStep = "align_observations"
			case "future":
				wantStep = "review_evidence_gaps"
			case "stale config":
				wantStep = "select_fresh_configuration_batch"
			}
			if got.Status != "partial" || len(got.Issues) != 1 || got.Issues[0].Code != tc.gap ||
				r.AdminComparison != "unknown" || r.LinkObservation != "unknown" || r.NextStep != wantStep {
				t.Fatalf("unusable evidence led to wrong conclusion %+v", got)
			}
			issue := got.Issues[0]
			if tc.id != "" && (issue.CollectionID != tc.id || issue.DeviceKey != r.DeviceKey) {
				t.Fatalf("lost issue provenance %+v", issue)
			}
		})
	}
}

func TestPortCheckAliasAndCLI(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	args := publishPortSamples(
		t,
		portConfiguration(at, "no shutdown"),
		portTelemetry(at, "s1", portUp),
		portTelemetry(at.Add(time.Second), "s2", portShut),
	)
	alias := callPortCheck(t, args)
	args["port"] = "GigabitEthernet1/0/1"
	full := callPortCheck(t, args)
	if alias.Status != "ok" || alias.Result.LinkObservation != "link_up" || !reflect.DeepEqual(alias, full) {
		t.Fatalf("alias or newer batch changed pinned observations %+v %+v", alias, full)
	}
	var out, diagnostics bytes.Buffer
	cli := native.Runtime{Extend: Register, Out: &out, Err: &diagnostics}
	argv, err := portSpec.operation().CommandLine(args)
	if err != nil || len(argv) < 2 || argv[0] != "netops" || argv[1] != "port-check" {
		t.Fatalf("unbound route %q %v", argv, err)
	}
	argv = argv[1:]
	if code := cli.Run(t.Context(), argv); code != 0 {
		t.Fatalf("CLI exited %d: %s %s", code, &diagnostics, &out)
	}
	var got portDocument
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || !reflect.DeepEqual(got, alias) {
		t.Fatalf("different CLI result %s (%v)", &out, err)
	}
}

func TestPortCheckScopeAndCancellation(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	args := publishPortSamples(t, portConfiguration(at, "no shutdown"), portTelemetry(at, "s1", portUp))
	op := portSpec.operation()
	bound, err := lookup(ForEnvironment("lab", ""), op.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, descriptor := range []operator.Operation{op, bound} {
		permission, scope := descriptor.ManagedAccess()
		if descriptor.Effect != "read" || permission != "sensitive_read" || scope != "port_sources" {
			t.Fatalf("unexpected access %s %s %s", descriptor.Effect, permission, scope)
		}
	}
	if doc, err := bound.Invoke(t.Context(), args); err == nil || doc != nil {
		t.Fatal("environment-bound route accepted an environment override")
	}
	local := maps.Clone(args)
	delete(local, "environment")
	if doc, err := bound.Invoke(t.Context(), local); err != nil || doc["status"] != "ok" {
		t.Fatalf("bound environment lookup failed %v %v", doc, err)
	}
	for _, field := range []string{"collect", "select", "command"} {
		in := maps.Clone(args)
		in[field] = true
		if doc, err := op.Invoke(t.Context(), in); !errors.Is(err, operator.ErrArguments) || doc != nil {
			t.Fatalf("unexpectedly accepted %s: %v %v", field, doc, err)
		}
	}
	restricted := op.WithDeviceAuthorization(t.Context(), func(source string, _ device.Device) bool {
		return source == "baseline"
	})
	if doc, err := op.Invoke(restricted, args); !errors.Is(err, operator.ErrDenied) || doc != nil {
		t.Fatalf("partial source grant allowed evidence access %v %v", doc, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if doc, err := op.Invoke(ctx, args); !errors.Is(err, context.Canceled) || doc != nil {
		t.Fatalf("canceled request yielded %v %v", doc, err)
	}
}

func TestPortCheckChangeBoundary(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	cfg := portConfiguration(at, "no shutdown")
	args := publishPortSamples(t, cfg, portTelemetry(at, "s1", portUp))
	layout, name, _, err := database(t.Context(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	layout.App = "baseline"
	for _, step := range []struct {
		end  time.Time
		code string
	}{{time.Time{}, "change_pending"}, {at, "change_invalidated"}} {
		if err := store.RecordChangeBoundary(t.Context(), layout.ChangeRoot(name), "write", []device.Device{cfg.Devices[0].Device}, step.end, nil); err != nil {
			t.Fatal(err)
		}
		got := callPortCheck(t, args)
		if got.Status != "partial" || got.Result.AdminComparison != "unknown" || len(got.Issues) == 0 || got.Issues[0].Code != "baseline."+step.code {
			t.Fatalf("pre-change evidence accepted %+v", got)
		}
	}
}

func TestPortCheckStraddlesWrite(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	cfg := portConfiguration(at.Add(time.Second), "shutdown")
	run := portTelemetry(at.Add(-time.Second), "s1", portUp)
	args := publishPortSamples(t, cfg, run)
	layout, name, _, err := database(t.Context(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	layout.App = "baseline"
	for _, end := range []time.Time{{}, at} {
		if err := store.RecordChangeBoundary(t.Context(), layout.ChangeRoot(name), "write", []device.Device{cfg.Devices[0].Device}, end, nil); err != nil {
			t.Fatal(err)
		}
	}
	got := callPortCheck(t, args)
	if got.Status != "partial" || got.Result.AdminComparison != "unknown" || len(got.Issues) != 1 || got.Issues[0].Code != "swtele.change_invalidated" || got.Issues[0].CollectionID != "s1" {
		t.Fatalf("joined across configuration change %+v", got)
	}
}

func TestPortCheckIgnoresUnrelatedRateGap(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	s := portSample{id: "s1", module: "swtele", command: "show interfaces", dimension: "interfaces", at: at,
		raw: "GigabitEthernet1/0/1 is up, line protocol is up\n  9223372037 seconds input rate 100 bits/sec, 1 packets/sec\n"}
	args := publishPortSamples(t, portConfiguration(at, "no shutdown"), s.collection())
	got := callPortCheck(t, args)
	if got.Status != "ok" || got.Result.LinkObservation != "link_up" {
		t.Fatalf("unrelated rate prevented interface check %+v", got)
	}
}

func TestPortCheckRejectsConflictingRuntime(t *testing.T) {
	for _, raw := range []string{
		"GigabitEthernet1/0/1 is up, line protocol is up\nGi1/0/1 is administratively down, line protocol is down\n",
		"GigabitEthernet1/0/1 is deleted, line protocol is down\n",
	} {
		at := time.Now().UTC().Add(-time.Minute)
		s := portSample{id: "s1", module: "swtele", command: "show interfaces", dimension: "interfaces", at: at, raw: raw}
		args := publishPortSamples(t, portConfiguration(at, "no shutdown"), s.collection())
		got := callPortCheck(t, args)
		if got.Status != "partial" || got.Result.LinkObservation != "unknown" || got.Result.Runtime != nil ||
			len(got.Issues) != 1 || got.Issues[0].Code != "swtele.interfaces_incomplete" {
			t.Fatalf("unreliable interface accepted %+v", got)
		}
	}
}

// Measure both selection modes including storage, decoding and result validation.
// The fixture deliberately excludes SSH, network latency and MCP transport.
func BenchmarkPortCheck(b *testing.B) {
	b.Run("pinned", func(b *testing.B) { benchmarkPortCheck(b, false) })
	b.Run("current", func(b *testing.B) { benchmarkPortCheck(b, true) })
}

func benchmarkPortCheck(b *testing.B, current bool) {
	b.Helper()
	at := time.Now().UTC().Add(-time.Minute)
	args := publishPortSamples(b, portConfiguration(at, "no shutdown"), portTelemetry(at, "s1", portDown))
	if current {
		args = currentPortArgs(args)
	}
	op := portSpec.operation()
	reg, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	ctx := b.Context()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			doc, err := reg.Call(ctx, op.ID, args, nil)
			if err != nil || doc["status"] != "ok" {
				b.Errorf("port check failed %v %v", doc, err)
				return
			}
		}
	})
}
