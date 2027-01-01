package suite

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/bam-cli/registration"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func containsClaim(claims []DiagnosticClaim, code string) bool {
	return slices.ContainsFunc(claims, func(c DiagnosticClaim) bool { return c.Code == code })
}

func TestDiagnosisAccountAccess(t *testing.T) {
	root := diagnosisRoot(t)
	publishStation(t.Context(), t, root, "w1", "private-ap", time.Now().UTC().Add(-time.Minute))
	op := diagnoseOperation()
	registry, err := operator.NewRegistry(assistantView([]operator.Operation{op}))
	if err != nil {
		t.Fatal(err)
	}
	args := input{"environment": "lab", "account": "hidden-user", "symptom": "connect", "collection": []string{"wireless=w1"}}
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	for _, denied := range []context.Context{
		t.Context(),
		operator.WithDiagnosisAccess(ctx, operator.DiagnosisAccess{AddressRegistration: true}),
		op.WithDeviceAuthorization(ctx, func(_ string, _ device.Device) bool { return false }),
	} {
		if _, err := registry.Call(denied, op.ID, args, operator.Grants{"sensitive_read": true}); !errors.Is(err, operator.ErrDenied) {
			t.Fatalf("sensitive argument without source permission: %v", err)
		}
	}
	doc, err := registry.Call(ctx, op.ID, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(doc)
	if err != nil || strings.Contains(string(wire), "hidden-user") || strings.Contains(string(wire), "private-ap") {
		t.Fatal("account or AP name in public diagnosis", err)
	}
	d, ok := doc["result"].(Diagnosis)
	if !ok || d.Target != "02:00:5e:10:00:01" || d.Symptom != "connect" || d.Impact.Scope != "endpoint" ||
		!containsClaim(d.Facts, "wireless.account_resolved") || !containsClaim(d.Hypotheses, "wireless.vlan_conflict") {
		t.Fatal("expected resolved account and authorized VLAN mismatch")
	}
	for _, claim := range slices.Concat(d.Facts, d.Exclusions, d.Hypotheses) {
		if len(claim.Evidence) == 0 {
			t.Fatalf("missing evidence for %s", claim.Code)
		}
		for _, id := range claim.Evidence {
			if id == "" || !slices.Contains(d.Evidence, id) {
				t.Fatalf("invalid reference for %s", claim.Code)
			}
		}
	}
}

func TestDiagnosisAccountPrivateCLI(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	publishStation(t.Context(), t, root, "w1", "AP1", time.Now().UTC().Add(-time.Minute))
	args := []string{"diagnose", "--environment", "lab", "--account", "hidden-user", "--symptom", "connect"}
	plain := runDutyQuery(t, 3, args...)
	raw := runDutyQuery(t, 3, append(args, "--json")...)
	if strings.Contains(plain+raw, "hidden-user") || !strings.Contains(raw, `"result_version":2`) || !json.Valid([]byte(raw)) {
		t.Fatal("invalid or sensitive report")
	}
	for _, label := range []string{"连接失败", "已确认", "可排除", "候选原因", "下一步", "影响范围"} {
		if !strings.Contains(plain, label) {
			t.Fatal("missing ticket section", label)
		}
	}
	bad := runDutyQuery(t, 2, "diagnose", "--environment", "lab", "--account", "hidden-user\n", "--json")
	if strings.Contains(bad, "hidden-user") {
		t.Fatal("usage error included account")
	}
}

func TestDiagnosisAccountNeverGuesses(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	publishStation(t.Context(), t, root, "w1", "AP1", time.Now().UTC().Add(-time.Minute))
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	for _, account := range []string{"hidden", "192.0.2.10", "02:00:5e:10:00:01"} {
		req := DiagnoseRequest{Environment: "lab", Account: account, To: "203.0.113.9", Select: []string{"site=hq"}}
		got, err := Diagnose(ctx, req)
		if err != nil || got.Target != "" || got.Status != "partial" || !slices.Contains(got.Gaps, "wireless.account_not_found") ||
			len(got.Collections) != 1 || len(got.Steps)+len(got.Hypotheses)+len(got.Facts)+len(got.refreshDomains()) > 0 {
			t.Fatal("nonmatching account expanded the investigation", err, got.Gaps)
		}
		raw, err := json.Marshal(got.document(req))
		if err != nil || strings.Contains(string(raw), account) {
			t.Fatal("account disclosed after failed resolution")
		}
	}
}

func TestDiagnosisTicketValidation(t *testing.T) {
	t.Parallel()
	snapshot := strings.Repeat("a", 64)
	for _, req := range []DiagnoseRequest{
		{}, {Account: "someone", Target: "192.0.2.10"}, {Account: "someone ", Symptom: "slow"},
		{Account: "someone", Collections: []string{"swtele=w1"}}, {Account: "someone", To: "192.0.2.10", PolicySnapshot: snapshot, Service: "tcp/443"},
		{Target: "192.0.2.10", Symptom: "unsupported"}, {Target: "192.0.2.10", Symptom: "unreachable"},
		{Target: "192.0.2.10", To: "192.0.2.11", Service: "udp/53"},
		{Target: "192.0.2.10", To: "192.0.2.11", PolicySnapshot: snapshot, Service: "tcp/443", Select: []string{"site=hq"}},
	} {
		if _, err := req.parse(); !errors.Is(err, ncli.ErrUsage) || strings.Contains(err.Error(), "someone") {
			t.Fatalf("bad request accepted or leaked account: %v", err)
		}
	}
}

func TestDiagnosisTicketRefreshIsWirelessOnly(t *testing.T) {
	diagnosisRoot(t)
	for _, symptom := range []string{"slow", "connect", "disconnect", "roam", "address", "unreachable"} {
		req := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", Symptom: symptom, Select: []string{"site=hq"}}
		if symptom == "unreachable" {
			req.To = "203.0.113.10"
		}
		got, err := Diagnose(t.Context(), req)
		if err != nil || got.Symptom != symptom || !slices.Equal(got.refreshDomains(), []string{"wireless"}) ||
			len(got.NextSteps) == 0 || got.Impact.Scope != "unverified" || len(got.Exclusions)+len(got.Hypotheses) > 0 {
			t.Fatal("unsubstantiated conclusion or unrelated refresh", symptom, got, err)
		}
		actions, _ := got.document(req)["next_actions"].([]input)
		if symptom == "disconnect" || symptom == "roam" {
			if len(actions) != 0 {
				t.Fatal("a current collection cannot reconstruct past movement", actions)
			}
			continue
		}
		if len(actions) != 1 {
			t.Fatal("expected one scoped preview", actions)
		}
		for _, a := range actions {
			if a["operation"] != "wireless.collect.preview" {
				t.Fatal("unrelated action", a["operation"])
			}
		}
		if req.To != "" {
			req.SrcScope.Region = "hq"
			actions, _ = got.document(req)["next_actions"].([]input)
			if len(actions) != 0 || !errors.Is(collectionScope(&req, true, false), ncli.ErrUsage) {
				t.Fatal("region constraint lost at refresh")
			}
		}
	}
}

func TestDiagnosisAddressRegistration(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Now().UTC().Add(-time.Minute)
	publishStation(t.Context(), t, root, "w1", "AP1", at)
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{AddressRegistration: true})
	const ip = "192.0.2.10"
	save := func(mac string, when time.Time) string {
		t.Helper()
		saved, err := registration.Save(ctx, filepath.Join(root, "lab.sqlite"), "lab", registration.Lookup{
			Server: "bam", ConfigurationID: 2, Subject: ip, ObservedAt: when,
			Addresses: []registration.Address{{Address: ip, MAC: mac, Name: "private-address-owner"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return saved.ID
	}
	req := DiagnoseRequest{Environment: "lab", Target: ip, Symptom: "address"}
	check := func(ctx context.Context, expectedID, gap string) {
		t.Helper()
		got, err := Diagnose(ctx, req)
		if err != nil || containsClaim(got.Facts, "bam.ip_mac_match") != (expectedID != "") ||
			expectedID != "" && !slices.Contains(got.Evidence, expectedID) || gap != "" && !slices.Contains(got.Gaps, gap) {
			t.Fatal("unexpected registration", got.Gaps, err)
		}
		raw, err := json.Marshal(got)
		if err != nil || strings.Contains(string(raw), "private-address-owner") || strings.Contains(string(raw), "02:00:5e:10:00:99") {
			t.Fatal("registration identity leak")
		}
	}
	save("02:00:5e:10:00:01", at.Add(-joinWindow-time.Second))
	check(ctx, "", "bam.time_unverified")
	save("", at.Add(-2*time.Second))
	check(ctx, "", "bam.registration_unverified")
	save("02:00:5e:10:00:99", at.Add(-time.Second))
	check(ctx, "", "bam.registration_mismatch")
	id := save("02:00:5e:10:00:01", at)
	check(ctx, id, "")
	check(t.Context(), "", "bam.registration_unverified")
	req.Target = "02:00:5e:10:00:01"
	check(ctx, id, "")
	req.Select = []string{"site=hq"}
	check(ctx, "", "bam.registration_unverified")
	req.Select, req.Collections = nil, []string{"wireless=w1"}
	check(ctx, "", "bam.registration_unverified")
}

func TestDiagnosisSnapshotRequiresExplicitAccess(t *testing.T) {
	diagnosisRoot(t)
	t.Setenv("GATEWORK_HOME", "")
	layout, _, _, _, err := databaseProfile(t.Context(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := layout.StorageProfile("lab")
	if err != nil {
		t.Fatal(err)
	}
	id := policyArchive(t, profile, false)
	req := DiagnoseRequest{Environment: "lab", Target: "198.51.100.9", To: "203.0.113.10", Service: "tcp/443", PolicySnapshot: id}
	ctx := context.WithValue(t.Context(), assistantKey{}, true)
	if _, err := Diagnose(ctx, req); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("ungranted snapshot was accepted", err)
	}
	ctx = operator.WithDiagnosisAccess(ctx, operator.DiagnosisAccess{PolicySnapshot: true})
	got, err := Diagnose(ctx, req)
	if err != nil || got.Status != "findings" || !containsClaim(got.Facts, "firemon.snapshot_deny") ||
		!slices.Contains(got.Evidence, id) || !slices.Contains(got.Gaps, "service.application_unverified") || got.Impact.Scope != "unverified" {
		t.Fatal(got, err)
	}
	req.To = "192.0.2.10"
	got, err = Diagnose(ctx, req)
	if err != nil || got.Status != "partial" || !containsClaim(got.Exclusions, "firemon.snapshot_deny") ||
		!slices.Contains(got.Gaps, "service.application_unverified") {
		t.Fatal("policy allow was used as live reachability", err)
	}
}

func TestDiagnosisAccountRefreshStaysPrivate(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	publishStation(t.Context(), t, root, "w1", "hidden-user", time.Now().UTC().Add(-time.Minute))
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	req := DiagnoseRequest{Environment: "lab", Account: "hidden-user", Select: []string{"site=hq"}}
	previous, err := Diagnose(ctx, req)
	if err != nil || previous.Target == "" || !slices.Equal(previous.refreshDomains(), []string{"wireless"}) {
		t.Fatal("missing account identity or unnecessary collection", err)
	}
	raw, err := json.Marshal(previous.document(req))
	if err != nil || strings.Contains(string(raw), req.Account) {
		t.Fatal("AP label disclosed an account")
	}
	calls := 0
	result, err := refreshDiagnosis(ctx, req, previous, func(_ context.Context, scope DiagnoseRequest, mod string) (string, error) {
		if mod != "wireless" || scope.Account != "" || scope.Target != "" || !slices.Equal(scope.Select, req.Select) {
			t.Fatal("collector received unrelated identity")
		}
		calls++
		return "partial-publication", errors.New("incomplete acquisition")
	})
	if err != nil || calls != 1 || result.Target != "" || len(result.Facts)+len(result.Steps)+len(result.Evidence) != 0 ||
		!slices.Contains(result.Gaps, "wireless.collection_failed") {
		t.Fatal("failed refresh reused an identity", err)
	}
}

func TestDiagnosisSymptomSpecificClaims(t *testing.T) {
	t.Parallel()
	makeReport := func(symptom, level string, stale bool) Diagnosis {
		d := newDiagnosis(DiagnoseRequest{Symptom: symptom}, "lab", "192.0.2.10", "")
		d.Steps = []DiagnosticStep{
			{Module: "wireless", Code: "station", Kind: "association", Basis: "observed", ObservationID: "station", DeviceKey: "ac"},
			{Module: "wireless", Code: "quality", Kind: "radio", Basis: "inferred", Level: level, RSSI: 15, QualityScore: new(42), ChannelUsage: new(0), Collection: "ac1", DeviceKey: "ac"},
			{Module: "wireless", Code: "authorized_vlan", Kind: "authorization", Basis: "observed", VLAN: 100, AuthorizedVLAN: 100, ObservationID: "auth", DeviceKey: "ac"},
		}
		if stale {
			d.gap("wireless.stale_evidence")
		}
		d.summarize()
		return d
	}
	slow := makeReport("slow", "warn", false)
	if !containsClaim(slow.Facts, "wireless.quality_score") || !containsClaim(slow.Hypotheses, "wireless.quality") ||
		!containsClaim(slow.Exclusions, "wireless.vlan_conflict") || !slices.Contains(slow.Gaps, "wireless.throughput_unverified") {
		t.Fatal(slow)
	}
	if !slices.ContainsFunc(slow.Facts, func(c DiagnosticClaim) bool { return strings.Contains(c.Detail, "0%") }) {
		t.Fatal("zero utilization was dropped")
	}
	for _, got := range []Diagnosis{makeReport("connect", "warn", false), makeReport("slow", "ok", false)} {
		if len(got.Hypotheses) > 0 {
			t.Fatal("unrelated or normal finding became a hypothesis")
		}
	}
	if stale := makeReport("slow", "warn", true); len(stale.Facts)+len(stale.Exclusions)+len(stale.Hypotheses) > 0 || stale.Impact.Scope != "unverified" {
		t.Fatal("stale evidence promoted to a current diagnosis")
	}
}
