package suite

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/bam-cli/registration"
	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
)

func TestPathImpactRequiresBoundObservations(t *testing.T) {
	ctx := store.WithPrivateEnvironment(t.Context(), "lab")
	const ip = "192.0.2.1"
	path := filepath.Join(diagnosisRoot(t), "lab.sqlite")
	now := time.Now().UTC().Add(-time.Second)
	mac, err := swtele.ParseMAC("00:11:22:33:44:55")
	if err != nil {
		t.Fatal(err)
	}
	save := func(config int64, at time.Time, link string) {
		t.Helper()
		_, err := registration.Save(ctx, path, "lab", registration.Lookup{Subject: ip, Server: "bam", ConfigurationID: config, ObservedAt: at, Addresses: []registration.Address{{Address: ip, MAC: link, Name: "never-projected"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	save(2, now.Add(-time.Hour), mac.String())
	port := access.Port{Mgmt: "192.0.2.20", Interface: "Eth1/1", Up: true, VLAN: 20, ObservedAt: now, RoleObservedAt: now}
	location := access.Location{Confidence: access.Exact, MAC: mac, Access: []access.Port{port}, Bindings: []access.Binding{{VRF: "blue"}}}
	end := fabric.PathEnd{IP: ip, Switch: "leaf", MAC: "0011.2233.4455", Port: "Ethernet1/1", VLAN: 20, VRF: "blue"}
	member := fabric.PathMember{DeviceKey: "leaf-key", Name: "leaf", Management: port.Mgmt, FirstObservedAt: now.Add(-time.Minute), ObservedAt: now, Evidence: []string{"obs-leaf"}}
	sw := telemetry.CollectionPath{CollectionID: "wired", Members: []telemetry.PathMember{{DeviceKey: "leaf-key", Management: port.Mgmt, Evidence: []string{"obs-fdb"}}}}
	fab := fabric.CollectionPath{CollectionID: "overlay", Members: []fabric.PathMember{member}}
	sw.Trace.From = location
	fab.Trace.From = end
	query := pathRequest{Source: ip, Destination: "192.0.2.2"}
	check := func(allow bool, wantAccess, wantReg string) {
		t.Helper()
		doc := newOutcome("path")
		r := pathReport{Source: ip, Destination: query.Destination, SWTele: &sw, Fabric: &fab}
		r.joinFabric(ip, sw.Trace.From, fab.Trace.From, doc)
		scope := (operator.Operation{}).WithDeviceAuthorization(ctx, func(module string, _ device.Device) bool { return module != "bam" || allow })
		if err := r.assessImpact(scope, path, query, doc, 2*time.Hour); err != nil {
			t.Fatal(err)
		}
		if len(r.Impact) != 8 || r.Impact[0].Status != wantAccess || r.Impact[1].Status != wantReg {
			t.Fatalf("unexpected impact: %+v", r.Impact)
		}
		for _, item := range r.Impact[2:] {
			if item.Status != "pending" {
				t.Fatal("unbound impact", item)
			}
		}
		if wantReg == "matched" {
			if len(doc.evidence) != 1 || !slices.Contains(r.Impact[1].Evidence, doc.evidence[0]) {
				t.Fatal("lost evidence", r.Impact)
			}
		} else if len(doc.evidence) > 0 || len(r.Impact[1].Evidence) > 0 {
			t.Fatal("disclosed unbound registration")
		}
		raw, err := json.Marshal(r.Impact)
		if err != nil || strings.Contains(string(raw), "never-projected") {
			t.Fatal("leaked registration")
		}
	}
	check(true, "matched", "pending")
	save(2, now.Add(-time.Second), "00:11:22:33:44:56")
	check(true, "matched", "pending")
	save(2, now, mac.String())
	check(true, "matched", "matched")
	check(false, "matched", "pending")
	replay := func(state, want string) {
		t.Helper()
		doc := newOutcome("path")
		r := pathReport{Environment: "lab", Source: ip, Destination: query.Destination, SWTele: &sw, Fabric: &fab}
		r.joinFabric(ip, location, end, doc)
		r.joinFabric(query.Destination, sw.Trace.To, fab.Trace.To, doc)
		doc.gap("wireless.client_coverage_incomplete")
		scope := (operator.Operation{}).WithDeviceAuthorization(ctx, func(module string, _ device.Device) bool {
			return module != "bam" && module != "firemon"
		})
		calls := 0
		scope = WithPathMonitor(scope, func(_ context.Context, q PathPort) (string, string) {
			calls++
			if q.Environment != "lab" || q.DeviceKey != member.DeviceKey || q.Management != port.Mgmt || q.Interface != port.Interface || !q.First.Equal(member.FirstObservedAt) || !q.Last.Equal(now) {
				t.Fatal("wrong attachment", q)
			}
			return "obs-1", state
		})
		if err := r.assessImpact(scope, path, query, doc, 2*time.Hour); err != nil {
			t.Fatal(err)
		}
		if len(r.Impact) != 8 || r.Impact[2].Status != want || r.Impact[2].Endpoint != ip || r.Impact[5].Status != "pending" || r.Impact[5].Endpoint != query.Destination || strings.Contains(r.Impact[6].Detail, "firemon.search") {
			t.Fatalf("unexpected replay: %+v", r.Impact)
		}
		if len(query.Pins) > 0 {
			if calls != 0 || len(doc.evidence) != 0 {
				t.Fatal("read current monitoring on a pinned replay")
			}
			return
		}
		if calls != 1 || !slices.Equal(doc.evidence, []string{"obs-1"}) || !slices.Equal(doc.evidence, r.Impact[2].Evidence) {
			t.Fatal("lost observation", r.Impact)
		}
		if want == "pending" && (r.Diagnosis == nil || r.Diagnosis.Finding != state || !strings.Contains(r.Diagnosis.Next, ip)) {
			t.Fatal("missing conflict guidance", r.Diagnosis)
		}
		if want == "pending" && !strings.Contains(r.Impact[2].Detail, "冲突") {
			t.Fatal("lost conflict", r.Impact)
		}
		r.Impact = nil
		doc.gap("stale_fabric")
		if err := r.assessImpact(scope, path, query, doc, 2*time.Hour); err != nil || calls != 1 || r.Impact[0].Status != "pending" || r.Impact[2].Status != "pending" {
			t.Fatal("joined stale attachments", err, r.Impact)
		}
	}
	replay("observed_up", "matched")
	replay("observed_down", "pending")
	replay("conflicting_states", "pending")
	query.Pins = map[string]string{"fabric": "overlay", "swtele": "wired"}
	replay("observed_up", "pending")
	check(true, "matched", "pending")
	query.Pins = nil
	fab.Trace.From.VRF = "red"
	check(true, "pending", "pending")
	fab.Trace.From = end
	save(3, now, mac.String())
	check(true, "matched", "pending")
}

func TestPathDiagnosisPrioritizesObservedEvidence(t *testing.T) {
	t.Parallel()
	doc := newOutcome("path")
	report := pathReport{Fabric: &fabric.CollectionPath{CollectionID: "fab", Evidence: []string{"hop-1"}}}
	report.Fabric.Trace.Break = &fabric.PathHop{Step: "网关", Hint: "核对网关", Verdict: fabric.PathVerdictFail}
	check := func(want string) {
		t.Helper()
		report.diagnosePath(pathRequest{}, doc)
		if report.Diagnosis == nil || report.Diagnosis.Finding != want || report.Diagnosis.Next == "" {
			t.Fatal(want, report.Diagnosis)
		}
	}
	check("fabric.forwarding_break")
	doc.gap("stale_fabric")
	check("stale_fabric")
	report.Impact = []pathImpact{{Domain: "policy", Decision: "deny", Detail: "离线拒绝"}}
	check("snapshot_denied")
	report.Impact = nil
	doc = newOutcome("path")
	report.Fabric.Trace.Break = nil
	report.Fabric.SourceCandidates.Attached = []fabric.PathLocation{{Region: "one"}, {Region: "two"}}
	check("ambiguous_endpoint")
}
