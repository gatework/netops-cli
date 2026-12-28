package suite

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestAdmissionChecksAllDomainsBeforeFirstDial(t *testing.T) {
	t.Parallel()
	var devices []device.Device
	for i := 1; i <= 66; i++ {
		devices = append(devices, device.Device{ID: fmt.Sprintf("s%d", i), Mgmt: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i)), Platform: "nxos", Site: "west"})
	}
	devices[len(devices)-1].Site = "east"
	inv, _ := device.New(devices)
	req := DiagnoseRequest{Target: "192.0.2.10", Select: []string{"site=west"}}
	prev := Diagnosis{Environment: "lab", Target: req.Target, Status: "partial", Gaps: []string{"wireless.missing_station", "swtele.missing_port", "baseline.stale_evidence"}, Evidence: []string{"receipt"}}
	for _, tc := range []struct {
		module       string
		count, total int
		reason       string
	}{
		{"swtele", 51, 66, "refresh_scope"}, {"swtele", 2, 2, "refresh_scope"}, {"swtele", 1, 0, "preview_unavailable"},
		{"baseline", 65, 66, "refresh_scope"}, {"wireless", 0, 66, "preview_unavailable"},
	} {
		previews := 0
		got, err := admitRefresh(t.Context(), req, prev, inv, func(_ context.Context, r DiagnoseRequest, m string) (collection.Preview, error) {
			previews++
			if r.Environment != "lab" {
				t.Fatal(r)
			}
			if m == tc.module {
				return collection.Preview{Targets: devices[:tc.count], InventorySize: tc.total}, nil
			}
			return collection.Preview{Targets: devices[:1], InventorySize: 66}, nil
		}, func(context.Context, DiagnoseRequest, string) (string, error) {
			t.Fatal("dial before global admission")
			return "", nil
		})
		next, _ := got.document(req)["next_actions"].([]input)
		if err != nil || previews != 3 || len(next) != 0 || len(got.Previews) != 3 || !slices.Equal(got.Evidence, prev.Evidence) || !slices.Contains(got.Gaps, tc.module+"."+tc.reason) {
			t.Fatal(tc, got, err)
		}
	}
	calls := 0
	_, err := admitRefresh(t.Context(), req, prev, inv, func(context.Context, DiagnoseRequest, string) (collection.Preview, error) {
		return collection.Preview{Targets: devices[:2], InventorySize: 66}, nil
	}, func(ctx context.Context, _ DiagnoseRequest, _ string) (string, error) {
		calls++
		if operator.LimitParallel(ctx, 20, 20) != 8 || collection.ValidateTargets(ctx, devices[:2]) != nil || collection.ValidateTargets(ctx, devices[2:4]) == nil || collection.ValidateTargets(ctx, devices[:1]) == nil {
			t.Fatal("guard lost")
		}
		return "", operator.ErrDenied
	})
	if err != nil || calls != 3 {
		t.Fatal(err, calls)
	}
}

func TestNativeDiagnosticPreviews(t *testing.T) {
	diagnosisRoot(t)
	dir := os.Getenv("GATEWORK_CONFIG_HOME")
	for name, body := range map[string]string{
		"netops.yml": "environments:\n  lab: {inventory: lab.yml}\n",
		"lab.yml": `devices:
  - {id: ac, mgmt: 192.0.2.1, platform: h3c_wireless, site: west}
  - {id: leaf, mgmt: 192.0.2.2, platform: cisco_nxos, site: west}
  - {id: sw, mgmt: 192.0.2.3, platform: h3c, site: west}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for mod, id := range map[string]string{"swtele": "sw", "wireless": "ac", "baseline": "leaf", "fabric": "leaf"} {
		req := DiagnoseRequest{Environment: "lab", Select: []string{"id=" + id}}
		scope, err := previewEvidence(t.Context(), req, mod)
		if err != nil || len(scope.Targets) != 1 || scope.Targets[0].ID != id || mod == "swtele" && scope.InventorySize != 3 {
			t.Errorf("%s %v %#v", mod, err, scope)
		}
	}
}

func TestMixedInventoryFleetRequiresPlan(t *testing.T) {
	t.Parallel()
	ac := device.Device{ID: "ac", Platform: "h3c_wireless", Mgmt: netip.MustParseAddr("192.0.2.1")}
	sw := device.Device{ID: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.2")}
	inv, _ := device.New([]device.Device{ac, sw})
	prev := Diagnosis{Environment: "lab", Target: "192.0.2.100", Status: "findings", Gaps: []string{"wireless.collection_unavailable"}}
	for _, excluded := range []bool{false, true} {
		req := DiagnoseRequest{Target: prev.Target}
		if excluded {
			req.Exclude = []string{"id=leaf"}
		}
		if err := collectionScope(&req, true, true); err != nil {
			t.Fatal(err)
		}
		called := false
		got, err := admitRefresh(t.Context(), req, prev, inv, func(context.Context, DiagnoseRequest, string) (collection.Preview, error) {
			return collection.Preview{Targets: []device.Device{ac}}, nil
		}, func(ctx context.Context, _ DiagnoseRequest, _ string) (string, error) {
			called = true
			return "", collection.ValidateTargets(ctx, []device.Device{ac})
		})
		if err != nil || called != excluded || !excluded && (!slices.Contains(got.Gaps, "wireless.refresh_scope") || got.Status != "findings") {
			t.Fatal(excluded, called, got, err)
		}
	}
}
