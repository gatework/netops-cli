package suite

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/inventory"
)

func TestUnsupportedConfigurationStopsEveryDomain(t *testing.T) {
	diagnosisRoot(t)
	dir := os.Getenv("GATEWORK_CONFIG_HOME")
	for name, body := range map[string]string{
		"netops.yml": "environments:\n  lab: {inventory: lab.yml}\n",
		"lab.yml": `devices:
  - {id: ac, mgmt: 192.0.2.1, platform: h3c_wireless, site: west}
  - {id: edge, mgmt: 192.0.2.2, platform: example_unsupported, site: west}
  - {id: leaf, mgmt: 192.0.2.3, platform: cisco_nxos, site: east}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := inventory.ReadFile(t.Context(), filepath.Join(dir, "lab.yml"))
	if err != nil {
		t.Fatal(err)
	}
	req := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", Select: []string{"site=west"}}
	prev := Diagnosis{Environment: req.Environment, Target: req.Target, Status: "findings", Gaps: []string{"wireless.missing_station", "baseline.stale_evidence"}, Evidence: []string{"prior"}}
	got, err := admitRefresh(t.Context(), req, prev, inv, previewEvidence, func(context.Context, DiagnoseRequest, string) (string, error) {
		t.Fatal("dial before every preflight has passed")
		return "", nil
	})
	if err != nil || len(got.Previews) != 2 || got.Previews[0].Reason != "" || got.Previews[1].Module != "baseline" || got.Previews[1].Reason != "unsupported_capability" || got.Status != "findings" || !slices.Equal(got.Evidence, prev.Evidence) {
		t.Fatal(got, err)
	}
	// Unsupported inventory outside the selected scope cannot block a valid request.
	req.Select = []string{"id=leaf"}
	if preview, err := previewEvidence(t.Context(), req, "baseline"); err != nil || len(preview.Targets) != 1 {
		t.Fatal(preview, err)
	}
}

func TestDiagnosisClockBoundary(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	req := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10"}
	sample := time.Now().UTC()
	publishStation(t.Context(), t, root, "valid", "AP1", sample.Add(-time.Minute))
	valid, err := Diagnose(t.Context(), req)
	if err != nil || len(valid.Collections) != 1 || valid.Collections[0].ID != "valid" || slices.Contains(valid.Gaps, "wireless.time_unverified") {
		t.Fatal(valid, err)
	}
	publishStation(t.Context(), t, root, "future", "AP2", sample.Add(48*time.Hour))
	now, err := Diagnose(t.Context(), req)
	if err != nil || now.Status == "ok" || !slices.Contains(now.Gaps, "wireless.time_unverified") || !slices.Contains(now.refreshDomains(), "wireless") {
		t.Fatal(now, err)
	}
	req.Collections = []string{"wireless=future"}
	history, err := Diagnose(t.Context(), req)
	if err != nil || len(history.Collections) != 1 || slices.Contains(history.Gaps, "wireless.time_unverified") {
		t.Fatal(history, err)
	}
	timing := newDiagnosisTiming(nil, false)
	d := Diagnosis{Status: "ok"}
	timing.check(&d, "baseline", timing.asOf)
	if d.Status != "ok" {
		t.Fatal(d)
	}
	timing.check(&d, "baseline", timing.asOf.Add(time.Nanosecond))
	timing.check(&d, "wireless", time.Time{})
	if !slices.Equal(d.Gaps, []string{"baseline.time_unverified", "wireless.time_unverified"}) {
		t.Fatal(d)
	}
}
