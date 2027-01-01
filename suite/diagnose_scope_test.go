package suite

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

const primaryAC = "  - {id: ac1, mgmt: 192.0.2.2, platform: h3c_wireless, site: hq}\n"
const secondaryAC = "  - {id: ac2, mgmt: 192.0.2.3, platform: h3c_wireless, site: hq}\n"

func diagnosisInventory(t *testing.T, devices string) {
	t.Helper()
	for name, body := range map[string]string{
		"netops.yml": "environments:\n  lab: {inventory: lab.yml}\n",
		"lab.yml":    "devices:\n" + devices + "  - {id: sw, mgmt: 192.0.2.4, platform: cisco_nxos, site: hq}\n",
	} {
		if err := os.WriteFile(filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// The two observed MACs belong to one account. A smaller publication does
// not prove that the user stopped using the second terminal.
func publishAccountRound(ctx context.Context, t *testing.T, root, id string, at time.Time, both bool) {
	t.Helper()
	m := stationMember(id, "ap1", at)
	members := []store.Member{m}
	if both {
		p := stationMember(id, "ap2", at)
		p.Device.ID, p.Device.Mgmt = "ac2", netip.MustParseAddr("192.0.2.3")
		p.Receipt.Device, p.Capture.Host = p.Device, p.Device.Mgmt
		for i := range p.Capture.Outputs {
			o := &p.Capture.Outputs[i]
			o.Raw = strings.NewReplacer("0200-5e10-0001", "0200-5e10-0002", "192.0.2.10", "192.0.2.11").Replace(o.Raw)
			p.Receipt.Dimensions[i].Commands[0].Digest = o.Digest()
		}
		for i, subject := range []string{"192.0.2.11", "02:00:5e:10:00:02"} {
			k := p.Receipt.DeviceKey()
			p.Locations[i].Subject, p.Locations[i].DeviceKey, p.Locations[i].ObservationID = subject, k, store.ObservationID(id, k, 0)
		}
		members = append(members, p)
	}
	if err := store.Publish(ctx, root, "lab", store.Collection{Module: "wireless", ID: id, Started: at, Finished: at, Devices: members}); err != nil {
		t.Fatal(err)
	}
}

func TestAccountScopeAcrossRounds(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC+secondaryAC)
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	now := time.Now().UTC().Add(-time.Minute)
	for round, id := range []string{"both", "one", "back"} {
		publishAccountRound(ctx, t, root, id, now.Add(time.Duration(round)*time.Second), round != 1)
		for _, sel := range []string{"", "site=hq", "id=ac1"} {
			q := DiagnoseRequest{Environment: "lab", Account: "hidden-user", Symptom: "connect"}
			if sel != "" {
				q.Select = []string{sel}
			}
			d, err := Diagnose(ctx, q)
			if err != nil || len(d.Collections) == 0 || d.Collections[0].ID != id {
				t.Fatalf("%s/%s: %v %v", id, sel, d.Collections, err)
			}
			if sel == "id=ac1" {
				if d.Target != "02:00:5e:10:00:01" || !containsClaim(d.Facts, "wireless.account_resolved") {
					t.Errorf("%s: explicit selector lost: %v", id, d.Gaps)
				}
				continue
			}
			want := "wireless.ambiguous_account"
			if round == 1 {
				want = "wireless.incomplete_account_scope"
			}
			if d.Status != "partial" || d.Target != "" || d.Impact.Scope != "unverified" || len(d.Collections) != 1 || len(d.Steps)+len(d.Facts)+len(d.Exclusions)+len(d.Hypotheses) != 0 || !slices.Contains(d.Gaps, want) {
				t.Errorf("%s/%s: wanted %s, got %s with %d steps and %v", id, sel, want, d.Status, len(d.Steps), d.Gaps)
			}
			raw, err := json.Marshal(d.document(q))
			if err != nil || strings.Contains(string(raw), "hidden-user") || strings.Contains(string(raw), "02:00:5e:10:00:01") {
				t.Error("unconfirmed identity in output")
			}
		}
	}
}

func TestStationCoverageAndReplay(t *testing.T) {
	root := diagnosisRoot(t)
	publishStation(t.Context(), t, root, "one", "ap1", time.Now().UTC().Add(-time.Minute))
	for _, list := range []string{primaryAC + secondaryAC, secondaryAC, strings.ReplaceAll(primaryAC, "ac1", "replacement")} {
		diagnosisInventory(t, list)
		for _, target := range []string{"192.0.2.10", "02:00:5e:10:00:01"} {
			req := DiagnoseRequest{Environment: "lab", Target: target, Symptom: "connect"}
			got, err := Diagnose(t.Context(), req)
			if err != nil || !slices.Contains(got.Gaps, "wireless.incomplete_controller_scope") || got.Status != "partial" || got.Impact.Scope != "unverified" || len(got.Exclusions)+len(got.Hypotheses) > 0 || containsClaim(got.Facts, "wireless.associated") {
				t.Errorf("unchecked current scope: %s %v %v", got.Status, got.Gaps, err)
			}
			if !slices.ContainsFunc(got.Steps, func(step DiagnosticStep) bool { return step.Kind == "association" && step.Basis == "inferred" }) {
				t.Error("lost candidate")
			}
			req.Collections = []string{"wireless=one"}
			pinned, err := Diagnose(t.Context(), req)
			if err != nil || !containsClaim(pinned.Facts, "wireless.associated") || slices.Contains(pinned.Gaps, "wireless.incomplete_controller_scope") {
				t.Errorf("history drift: %v %v", pinned.Gaps, err)
			}
		}
	}
}

func TestCurrentScopeWithoutInventory(t *testing.T) {
	root := diagnosisRoot(t)
	publishStation(t.Context(), t, root, "one", "ap1", time.Now().UTC().Add(-time.Minute))
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	q := DiagnoseRequest{Environment: "lab", Account: "hidden-user"}
	for _, configured := range []bool{false, true} {
		if configured {
			diagnosisInventory(t, primaryAC)
			if err := os.Remove(filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "lab.yml")); err != nil {
				t.Fatal(err)
			}
		}
		d, err := Diagnose(ctx, q)
		if err != nil || d.Target != "" || d.ControllerCoverage == nil || d.ControllerCoverage.Basis != "unavailable" || len(d.refreshDomains()) != 0 || !slices.Contains(d.Gaps, "wireless.incomplete_account_scope") {
			t.Fatalf("missing inventory, configured=%v: %v %v", configured, d.Gaps, err)
		}
	}
	q.Collections = []string{"wireless=one"}
	pinned, err := Diagnose(ctx, q)
	if err != nil || pinned.Target == "" || pinned.ControllerCoverage == nil || pinned.ControllerCoverage.Basis != "batch" || !pinned.ControllerCoverage.Complete {
		t.Fatalf("pinned identity not scoped to batch: %v %v", pinned.Gaps, err)
	}
}

func TestRefreshRequiresCurrentControllers(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC+secondaryAC)
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	req := DiagnoseRequest{Account: "hidden-user", Environment: "lab", Select: []string{"site=hq"}}
	d, err := refreshDiagnosis(ctx, req, Diagnosis{Environment: "lab", Gaps: []string{"wireless.collection_unavailable"}}, func(ctx context.Context, _ DiagnoseRequest, _ string) (string, error) {
		publishStation(ctx, t, root, "fresh", "ap1", time.Now().UTC().Add(-time.Minute))
		return "fresh", nil
	})
	c := d.ControllerCoverage
	if err != nil || d.Target != "" || !slices.Contains(d.Gaps, "wireless.incomplete_account_scope") || c == nil || c.Basis != "inventory" || c.Expected != 2 || c.Observed != 1 || c.Verified != 1 || c.Complete {
		t.Fatalf("scoped refresh widened to replay: %v %v %v", c, d.Gaps, err)
	}
	actions, _ := d.document(req)["next_actions"].([]input)
	if len(actions) != 1 || actions[0]["operation"] != "wireless.coverage" {
		t.Fatalf("expected a scoped coverage read: %v", actions)
	}
	args, _ := actions[0]["arguments"].(input)
	if args["environment"] != "lab" || args["device_key"] != c.Unverified[0] || len(args) != 2 {
		t.Fatalf("unexpected coverage arguments: %v", args)
	}
	plain := runDutyQuery(t, 1, "diagnose", "--environment", "lab", "--account", "hidden-user", "--select", "site=hq")
	if strings.Contains(plain, "hidden-user") || strings.Contains(plain, "建议补采") || !strings.Contains(plain, "1/2 台 AC") || !strings.Contains(plain, "wireless coverage") || !strings.Contains(plain, c.Unverified[0]) {
		t.Fatal("expected a scope-preserving, offline coverage command")
	}
	req.Exclude = []string{"id=ac2"}
	d, err = Diagnose(ctx, req)
	if err != nil || d.Target == "" || d.ControllerCoverage == nil || d.ControllerCoverage.Expected != 1 || !d.ControllerCoverage.Complete {
		t.Fatalf("exclude: %v %v %v", d.ControllerCoverage, d.Gaps, err)
	}
}

// A third, missing controller cannot invalidate an existing conflict, just
// as one visible client cannot establish uniqueness in a partial batch.
func TestAmbiguousAccountWithMissingPeer(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC+secondaryAC+"  - {id: ac3, mgmt: 192.0.2.5, platform: h3c_wireless, site: hq}\n")
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{Account: true})
	publishAccountRound(ctx, t, root, "pair", time.Now().UTC().Add(-time.Minute), true)
	q := DiagnoseRequest{Environment: "lab", Account: "hidden-user", Symptom: "connect"}
	d, err := Diagnose(ctx, q)
	if err != nil || d.Status != "partial" || d.Target != "" || len(d.Steps)+len(d.Facts)+len(d.Hypotheses) != 0 ||
		!slices.Contains(d.Gaps, "wireless.ambiguous_account") || !slices.Contains(d.Gaps, "wireless.incomplete_account_scope") {
		t.Fatalf("lost conflict or missing scope: %v %v", d.Gaps, err)
	}
	if d.ControllerCoverage == nil || d.ControllerCoverage.Verified != 2 || d.ControllerCoverage.Expected != 3 || len(d.coverageTargets()) != 1 {
		t.Fatal("wrong coverage")
	}
}
