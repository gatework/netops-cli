package netops

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
)

func TestScopedStatusRestrictsCoverageBeforeVerification(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, diag := testRuntime(t, d)
	visible, hidden := testDevice("1"), testDevice("2")
	hidden.Name = "private-switch"
	r.Source = inventory.Static{Records: []device.Device{visible, hidden}}
	for _, args := range [][]string{
		{"collect", "--quiet", "--parallel", "1"},
		{"collect", "--command", "show version", "--quiet", "--parallel", "1"},
	} {
		if code := r.Run(t.Context(), args); code != 0 {
			t.Fatalf("%v: %d %s", args, code, diag)
		}
	}
	before := d.opened
	// A broken body outside the grant must affect neither status nor counts.
	if err := os.WriteFile(filepath.Join(r.latest(), "backup", hidden.Name+"-"+hidden.Mgmt.String()+".txt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, dev device.Device) bool {
		return module == "netops" && dev.ID == visible.ID
	})
	for _, args := range [][]string{
		{"cache", "status", "--json", "--quiet"},
		{"cache", "status", "--json", "--quiet", "--select", "ip=192.0.2.1-2"},
	} {
		out.Reset()
		diag.Reset()
		code := r.Run(ctx, args)
		var doc struct{ Result collectionObservations }
		if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || strings.Contains(out.String(), hidden.Name) || strings.Contains(out.String(), hidden.Mgmt.String()) || d.opened != before {
			t.Fatalf("scoped status exit %d: %s / %s", code, out, diag)
		}
		s := doc.Result
		if len(s.Devices) != 1 || len(s.Runtime) != 1 || s.Devices[0].Device != visible.ID || s.Backup == nil || s.Backup.Counts.Selected != 1 || s.Backup.Counts.Available != 1 {
			t.Fatalf("incorrect scoped totals: %s", out)
		}
	}
	// A grant on the same address in another view must not recover either
	// the backup or the runtime receipt.
	visible.Labels = map[string]string{"view": "other"}
	r.Source = inventory.Static{Records: []device.Device{visible, hidden}}
	out.Reset()
	code := r.Run(ctx, []string{"cache", "status", "--json", "--quiet"})
	var doc struct{ Result collectionObservations }
	if code != 1 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Backup != nil || len(doc.Result.Runtime) != 0 || len(doc.Result.Devices) != 1 || doc.Result.Devices[0].Covered {
		t.Fatalf("reassigned view inherited evidence: %s", out)
	}
}

func TestSnapshotsRequireWholeEnvironment(t *testing.T) {
	t.Parallel()
	r, out, diag := testRuntime(t, &fakeDialer{})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sw1-192.0.2.1.txt"), []byte("hostname sw1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	id := importTestSnapshot(t, &r, out, dir, testDevice("1"))
	scoped := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
		return module == "netops" && d.ID == "1"
	})
	full := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool { return module == "netops" })
	for _, args := range [][]string{
		{"snapshot", "list", "--json"},
		{"snapshot", "show", id, "--json"},
	} {
		out.Reset()
		diag.Reset()
		code := r.Run(scoped, args)
		var doc struct {
			Operation, Status string
			Result            any
		}
		if code != 1 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Status != "denied" || doc.Operation != "netops.snapshot."+args[1] || doc.Result != nil || strings.Contains(out.String()+diag.String(), id) {
			t.Fatalf("scoped %v exit %d: %s / %s", args, code, out, diag)
		}
		out.Reset()
		diag.Reset()
		want := id
		if args[1] == "show" {
			want = `"integrity":"verified"`
		}
		if code := r.Run(full, args); code != 0 || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), want) {
			t.Fatalf("full access %v exit %d: %s / %s", args, code, out, diag)
		}
	}
}
