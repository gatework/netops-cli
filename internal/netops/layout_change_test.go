package netops

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLayoutPlanAndReceiptSurviveRelocation(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	r := managedRuntime(t, root)
	r.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r.Dialer = d
	var out, diag bytes.Buffer
	r.Out = &out
	r.Err = &diag
	commandJSON(t, r, 0, "settings", "init")
	if err := os.WriteFile(filepath.Join(root, "environments/lab/config/inventory.yml"), []byte("devices:\n  - {id: sw1, name: sw1, mgmt: 192.0.2.1, platform: cisco_ios}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "environments/lab/config/known_hosts"), []byte("initial trust file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sw1-192.0.2.1.txt"), []byte(d.s.text), 0600); err != nil {
		t.Fatal(err)
	}
	var imp struct{ Result struct{ Snapshot string } }
	if err := json.Unmarshal([]byte(commandJSON(t, r, 0, "cache", "import", dir)), &imp); err != nil {
		t.Fatal(err)
	}
	plan := issueTestPlan(t, r, &out, "save", "--snapshot", imp.Result.Snapshot, "--select", "id=sw1")
	if d.opened != 0 {
		t.Fatal("planning dialed a device")
	}
	shown := commandJSON(t, r, 0, "change", "--show", plan)
	if strings.Contains(shown, "known_hosts_sha256") || strings.Contains(shown, root) {
		t.Fatal("private binding leaked in review")
	}
	var receipt struct{ Result attemptSummary }
	if err := json.Unmarshal([]byte(commandJSON(t, r, 0, "change", "--apply", plan, "--confirm", plan, "--quiet")), &receipt); err != nil {
		t.Fatal(err)
	}
	id := receipt.Result.ID
	commandJSON(t, r, 0, "change", "--verify", id, "--quiet")
	if filepath.IsAbs(receipt.Result.Directory) {
		t.Error("absolute batch in receipt")
	}
	moved := filepath.Join(parent, "moved")
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	r.Environ["GATEWORK_HOME"] = moved
	commandJSON(t, r, 0, "change", "--verify", id, "--quiet")
	if got := issueTestPlan(t, r, &out, "save", "--snapshot", imp.Result.Snapshot, "--select", "id=sw1"); got != plan {
		t.Error("root move changed plan digest")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("old root reused", err)
	}
	before := d.opened
	if err := os.WriteFile(filepath.Join(moved, "environments/lab/config/known_hosts"), []byte("different host key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 2, "change", "--verify", id, "--quiet")
	if d.opened != before {
		t.Fatal("changed host keys allowed a connection")
	}
}
