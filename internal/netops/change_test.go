package netops

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/capture"
	settingcli "github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"
)

func issueTestPlan(t *testing.T, r Runtime, out *bytes.Buffer, kind string, args ...string) string {
	t.Helper()
	out.Reset()
	args = append([]string{"change", "--plan", "--kind", kind, "--quiet", "--json"}, args...)
	if code := r.Run(t.Context(), args); code != 0 {
		t.Fatalf("%v: %d: %s %v", args, code, out, r.Err)
	}
	var doc struct {
		Schema, Operation string
		Result            review
	}
	want := "netops.change.plan." + kind
	if kind == "topology" {
		want = "netops.change.plan"
		if slices.Contains(args, "--live") {
			want += ".live"
		} else if slices.Contains(args, "--collect") {
			want += ".collect"
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != want || !doc.Result.Digest.Valid() {
		t.Fatalf("invalid plan: %s, %v", out, err)
	}
	out.Reset()
	return string(doc.Result.Digest)
}

func configureTestEnvironment(t *testing.T, r *Runtime, ds ...device.Device) {
	t.Helper()
	dir := filepath.Join(r.env().ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	body, err := yaml.Marshal(map[string][]device.Device{"devices": ds})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "inventory.yml"), body)
	write(filepath.Join(dir, "operator-network.yml"), []byte("inventory: inventory.yml\n"))
	write(r.env().ConfigPath(), []byte("environment: operator-network\n"))
	r.Source = nil
}

func importTestSnapshot(t *testing.T, r *Runtime, out *bytes.Buffer, dir string, ds ...device.Device) string {
	t.Helper()
	configureTestEnvironment(t, r, ds...)
	out.Reset()
	code := r.Run(t.Context(), []string{"cache", "import", dir, "--json"})
	var d struct {
		Result struct {
			Snapshot string
			Members  []struct{ Status string }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &d); err != nil || !evidence.Digest(d.Result.Snapshot).Valid() || len(d.Result.Members) != len(ds) {
		t.Fatalf("import: %s, %v (%v)", out, err, r.Err)
	}
	want := 0
	for _, m := range d.Result.Members {
		if m.Status != "available" {
			want = 1
		}
	}
	if code != want {
		t.Fatalf("import: code %d, want %d: %s", code, want, out)
	}
	out.Reset()
	return d.Result.Snapshot
}

func TestChangeRejectsCrossActionInputsBeforeReadingSettings(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{}}
	r, out, diagnostic := testRuntime(t, d)
	r.Environ["NETOPS_CONFIG"] = filepath.Join(r.Home, "missing")
	digest := strings.Repeat("a", 64)
	attempt := strings.Repeat("b", 32)
	for _, args := range [][]string{
		{}, {"--plan"}, {"--plan", "--show", digest}, {"--plan", "--apply", digest}, {"--plan", "--verify", attempt},
		{"--show", digest, "--apply", digest}, {"--show", digest, "--verify", attempt}, {"--apply", digest, "--verify", attempt},
		{"--show", digest, "--confirm", digest}, {"--show", digest, "--select", "id=1"}, {"--verify", attempt, "--backup"},
		{"--apply", digest, "--confirm", digest, "--exclude", "id=1"}, {"--show", "short"}, {"--verify", digest},
		{"--plan", "--kind", "deploy", "--live"}, {"--plan", "--kind", "topology", "--script", "test"},
		{"--plan", "--kind", "topology", "--collect", "--max-age", "-1m"},
	} {
		diagnostic.Reset()
		cmd := append([]string{"change"}, args...)
		if code := r.Run(t.Context(), cmd); code != 2 || out.Len() != 0 || d.opened != 0 || !strings.Contains(diagnostic.String(), "命令用法错误") {
			t.Fatalf("%v: exit %d, opens %d, diagnostic %q", cmd, code, d.opened, diagnostic)
		}
	}
}

func TestReviewedScriptAndAttemptReadback(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname applied\n"}}
	r, out, diag := testRuntime(t, d)
	script := filepath.Join(r.Home, "deploy.txt")
	const original = "private command"
	if err := os.WriteFile(script, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	id := issueTestPlan(t, r, out, "deploy", "--script", script, "--snapshot", scriptSnapshot(t, &r, out, d.s.text, testDevice("1")), "--save", "--backup")
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	if code := r.Run(t.Context(), []string{"change", "--show", id, "--format", "json"}); code != 0 || d.opened != 0 {
		t.Fatalf("offline review: exit %d, opens %d: %s", code, d.opened, diag)
	}
	var reviewed struct {
		Schema, Operation string
		Result            review
	}
	if err := json.Unmarshal(out.Bytes(), &reviewed); err != nil || reviewed.Schema != "gatework.operation.v2" || reviewed.Operation != "netops.change.show" ||
		string(reviewed.Result.Digest) != id || reviewed.Result.Scripts[""].Count != 1 || strings.Contains(out.String(), original) {
		t.Fatalf("incorrect offline review: %s", out)
	}
	for _, args := range [][]string{{"change", "--apply", id}, {"change", "--apply", id, "--confirm", id[:12]}, {"change", "--apply", id, "--confirm", strings.Repeat("0", 64)}, {"change", "--apply", id, "--confirm", id, "--save"}} {
		if code := r.Run(t.Context(), args); code != 2 || d.opened != 0 {
			t.Fatalf("%v: %d, dials %d", args, code, d.opened)
		}
	}
	root := filepath.Join(r.env().ToolDir("operator-network"), "changes")
	if _, err := os.Stat(filepath.Join(root, "attempts")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unapproved attempt: %v", err)
	}
	run := func(want int, args ...string) attemptSummary {
		t.Helper()
		out.Reset()
		diag.Reset()
		args = append(args, "--json", "--quiet")
		if code := r.Run(t.Context(), args); code != want {
			t.Fatalf("%v: got %d, want %d: %s %s", args, code, want, diag, out)
		}
		if strings.Contains(out.String()+diag.String(), original) {
			t.Fatal("sensitive script in output")
		}
		var doc struct {
			Schema, Operation string
			Result            attemptSummary
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != "netops.change."+strings.TrimPrefix(args[1], "--") {
			t.Fatalf("incorrect action result: %s", out)
		}
		return doc.Result
	}
	a := run(0, "change", "--apply", id, "--confirm", id)
	if a.ID == "" || a.Plan != id || a.State != "completed" || !a.Success || !slices.Equal(d.s.calls, []string{"config", original, "config", "save"}) {
		t.Fatalf("apply: %+v, calls %v", a, d.s.calls)
	}
	if len(a.Artifacts) != 1 || !a.Artifacts[0].Durable {
		t.Fatal("missing durable backup")
	}
	shown := run(0, "change", "--show", a.ID)
	if shown.Plan != a.Plan || shown.Directory != a.Directory || d.opened != 1 {
		t.Fatal("attempt not independently readable")
	}
	if got := run(0, "change", "--verify", a.ID); got.Targets[0].Status != "verified" || !slices.Equal(d.s.calls, []string{"config", original, "config", "save", "config"}) {
		t.Fatal("readback failed")
	}
	d.s.text = "hostname drifted\n"
	got := run(1, "change", "--verify", a.ID)
	if got.Targets[0].Reason != "drifted" {
		t.Fatalf("drift passed: %+v", got)
	}
	history := run(0, "change", "--show", a.ID)
	if history.State != "completed" || history.Verification == nil || history.Verification.State != "unverified" || history.Verification.Targets[0].Reason != "drifted" {
		t.Fatalf("lost the original or latest verification: %+v", history)
	}
	d.s.calls = nil
	refused := run(1, "change", "--apply", id, "--confirm", id)
	if refused.State != "failed" || refused.Targets[0].Reason != "drifted" || !slices.Equal(d.s.calls, []string{"config"}) {
		t.Fatal("drift did not stop before the first write")
	}
	d.s.text = "hostname applied\n"
	second := run(0, "change", "--apply", id, "--confirm", id)
	if a.ID == second.ID || a.Directory == second.Directory {
		t.Fatal("reused attempt")
	}
	if err := os.WriteFile(filepath.Join(root, "plans", id+".json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	dials := d.opened
	out.Reset()
	if code := r.Run(t.Context(), []string{"change", "--apply", id, "--confirm", id}); code != 1 || d.opened != dials {
		t.Fatalf("tampered plan: %d", code)
	}
}

func TestEnvironmentCacheAccountsForUnobservedMembersAndPins(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname observed\n"}}
	r, out, diag := testRuntime(t, d)
	r.Environ["GATEWORK_CONFIG_HOME"] = filepath.Join(r.Home, "config")
	r.Environ["GATEWORK_DATA_HOME"] = filepath.Join(r.Home, "data")
	first, second := testDevice("1"), testDevice("2")
	root := t.TempDir()
	at := time.Now().Add(-5 * 24 * time.Hour).UTC()
	recorded := capture.Capture{Host: first.Mgmt, Outputs: []capture.Output{
		{Command: "show cdp neighbors detail", Raw: "Device ID: peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", RecordedAt: at},
		{Command: "show running-config", Raw: "interface GigabitEthernet1/0/1\n!\n", RecordedAt: at},
	}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(root, first.Mgmt.String()), "operator-network", first, recorded); err != nil {
		t.Fatal(err)
	}
	// A partial import creates a pinned record of the missing member but
	// leaves the active cache alone. Seed its prior, complete selection.
	active, err := snapshot.OpenDevice(filepath.Join(r.env().EnvironmentDir("operator-network"), "cache"), first)
	if err != nil {
		t.Fatal(err)
	}
	if err := active.Save(t.Context(), recorded); err != nil {
		t.Fatal(err)
	}
	id := importTestSnapshot(t, &r, out, root, first, second)
	if err := os.WriteFile(r.env().ConfigPath(), []byte("environment: operator-network\nsnapshot: "+id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) []byte {
		t.Helper()
		out.Reset()
		diag.Reset()
		args = append(args, "--json", "--quiet")
		if code := r.Run(t.Context(), args); code != want {
			t.Fatalf("%v: exit %d, want %d, stderr %q stdout %s", args, code, want, diag, out)
		}
		return out.Bytes()
	}
	for _, tc := range []struct {
		flags     []string
		selection string
	}{{nil, "settings"}, {nil, "GATEWORK_ENVIRONMENT"}, {[]string{"--environment", "operator-network"}, "flag"}} {
		if tc.selection != "settings" {
			r.Environ["GATEWORK_ENVIRONMENT"] = "operator-network"
		}
		var loc struct {
			Result struct {
				settingcli.Locations
				Settings settings
			}
		}
		if err := json.Unmarshal(run(0, append([]string{"settings", "show"}, tc.flags...)...), &loc); err != nil {
			t.Fatal(err)
		}
		l := loc.Result
		if l.EnvironmentSource != tc.selection || l.Environment != "operator-network" || l.Source != "home" || l.InventorySource != "environment" || l.EnvironmentPath != filepath.Join(r.env().ConfigDir(), "environments", "operator-network.yml") || l.Settings.Snapshot != id || l.Settings.Inventory != l.Inventory {
			t.Fatalf("incorrect settings provenance: %+v", l)
		}
		if l.ConfigDir != r.env().ConfigDir() || l.ConfigDirSource != "GATEWORK_CONFIG_HOME" || l.DataRoot != r.env().DataRoot() || l.DataRootSource != "GATEWORK_DATA_HOME" || l.ToolDir != r.env().ToolDir(l.Environment) || l.SnapshotsDir != filepath.Join(r.env().EnvironmentDir(l.Environment), "snapshots") {
			t.Fatalf("incorrect effective locations: %+v", l)
		}
	}
	var status struct{ Result collectionObservations }
	if err := json.Unmarshal(run(1, "cache", "status"), &status); err != nil {
		t.Fatal(err)
	}
	rows := status.Result.Devices
	if status.Result.Environment != "operator-network" || len(rows) != 2 || rows[0].Answers != 2 || !rows[0].Covered || rows[1].Covered {
		t.Fatal(rows)
	}
	run(0, "cache", "status", "--select", "id=1")
	var shown struct {
		Result struct {
			Members []struct{ Status, Integrity string }
		}
	}
	if err := json.Unmarshal(run(0, "snapshot", "show", id), &shown); err != nil || len(shown.Result.Members) != 2 || shown.Result.Members[0].Integrity != "verified" || shown.Result.Members[1].Status != "missing" || shown.Result.Members[1].Integrity != "unavailable" {
		t.Fatal(shown, err)
	}
	var list struct{ Result []string }
	if err := json.Unmarshal(run(0, "snapshot", "list"), &list); err != nil || !slices.Equal(list.Result, []string{id}) {
		t.Fatal(list, err)
	}
	var stored struct {
		Result    runResult
		Freshness []struct {
			Oldest time.Time
			Stale  []string
		}
	}
	if err := json.Unmarshal(run(0, "topology", "discover", "--select", "id=1"), &stored); err != nil || len(stored.Result.Topology) != 1 || len(stored.Freshness) != 1 || !stored.Freshness[0].Oldest.Equal(at) || len(stored.Freshness[0].Stale) != 1 {
		t.Fatalf("pinned evidence: %+v, %v", stored, err)
	}
	// An imported transcript can inform discovery, but cannot prove the
	// identity of the session that produced it.
	run(1, "change", "--plan", "--kind", "topology", "--select", "id=1")
	if d.opened != 0 {
		t.Fatal("unverified import opened a device")
	}
	run(1, "change", "--plan", "--kind", "topology", "--select", "id=2")
	run(0, "collect", "--select", "id=2")
	if err := json.Unmarshal(run(0, "cache", "status"), &status); err != nil || status.Result.Devices[1].Configuration == nil || status.Result.Backup == nil || status.Result.Backup.Counts.Available != 1 || d.opened != 1 {
		t.Fatalf("domain receipt and shared archive: %+v %v", status, err)
	}
}

func TestCloseFailureAndReassignedDevice(t *testing.T) {
	t.Parallel()
	dev := testDevice("1")
	d := &fakeDialer{s: &fakeSession{text: "observed configuration"}, closeErr: errors.New("close failed")}
	r, out, diag := testRuntime(t, d)
	configureTestEnvironment(t, &r, dev)
	script := filepath.Join(r.Home, "script")
	if err := os.WriteFile(script, []byte("cmd"), 0600); err != nil {
		t.Fatal(err)
	}
	id := issueTestPlan(t, r, out, "deploy", "--script", script, "--snapshot", scriptSnapshot(t, &r, out, d.s.text, testDevice("1")), "--backup")
	args := []string{"change", "--apply", id, "--confirm", id, "--quiet", "--json"}
	if code := r.Run(t.Context(), args); code != 4 {
		t.Fatalf("close failure: %d %s %s", code, out, diag)
	}
	var doc struct{ Result attemptSummary }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.State != "uncertain" || len(doc.Result.Artifacts) != 1 || !doc.Result.Artifacts[0].Durable {
		t.Fatalf("lost receipt: %v %v", doc, err)
	}
	out.Reset()
	if code := r.Run(t.Context(), []string{"change", "--verify", doc.Result.ID, "--quiet", "--json"}); code != 4 || d.opened != 1 {
		t.Fatalf("uncertain receipt: %d dials %d", code, d.opened)
	}
	dev.ID = "replacement"
	configureTestEnvironment(t, &r, dev)
	if code := r.Run(t.Context(), args); code != 2 || d.opened != 1 {
		t.Fatalf("reassigned identity: exit %d dials %d", code, d.opened)
	}
}

func scriptSnapshot(t *testing.T, r *Runtime, out *bytes.Buffer, text string, ds ...device.Device) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range ds {
		if err := os.WriteFile(filepath.Join(dir, d.Name+"-"+d.Mgmt.String()+".txt"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return importTestSnapshot(t, r, out, dir, ds...)
}
