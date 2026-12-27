package netops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func TestManagedScriptUsesReviewedBaselineAndNativeReceipt(t *testing.T) {
	const baseline = "hostname sw1\n"
	const scriptLine = "description reviewed"
	d := &fakeDialer{s: &fakeSession{text: baseline}}
	r, out, diagnostic := testRuntime(t, d)
	dev := testDevice("1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sw1-192.0.2.1.txt"), []byte(baseline), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot := importTestSnapshot(t, &r, out, dir, dev)
	t.Setenv("GATEWORK_CONFIG_HOME", r.env().ConfigDir())
	script := filepath.Join(r.Home, "script.txt")
	if err := os.WriteFile(script, []byte(scriptLine), 0600); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(r.Home, "deployment.env")
	if err := os.WriteFile(cred, []byte("NC_DEVICE_PASSWORD=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", cred)
	ops := operator.BindManagedChange([]operator.Operation{{ID: "netops.change.apply", Effect: "operator_cli"}}, "netops", "operator-network", func(ctx context.Context, args []string, w, diag io.Writer) int {
		handler := r
		handler.Out = w
		handler.Err = io.MultiWriter(diag, diagnostic)
		return handler.Run(ctx, args)
	})
	review, execute := ops[0].ManagedChange()
	old := issueTestPlan(t, r, out, "deploy", "--script", script)
	if _, _, _, err := review(t.Context(), old); err == nil {
		t.Fatal("unversioned script admitted")
	}
	if code := r.Run(t.Context(), []string{"change", "--apply", old, "--confirm", old}); code != 2 || d.opened != 0 {
		t.Fatal("missing configuration baseline admitted by CLI")
	}
	ref := issueTestPlan(t, r, out, "deploy", "--script", script, "--snapshot", snapshot)
	body, targets, action, err := review(t.Context(), ref)
	if err != nil || len(targets) != 1 || action != "deploy" || !strings.Contains(body, scriptLine) || !strings.Contains(body, snapshot) || d.opened != 0 {
		t.Fatalf("review %q, targets %v: %v; %v", body, targets, err, diagnostic)
	}
	raw, err := json.Marshal(struct {
		Review  string
		Targets []device.Device
		Action  string
	}{body, targets, action})
	if err != nil {
		t.Fatal(err)
	}
	hash := string(evidence.DigestOf(raw))
	replacement := dev
	replacement.ID = "replacement"
	configureTestEnvironment(t, &r, replacement)
	if _, _, _, err := review(t.Context(), ref); err == nil {
		t.Fatal("native plan rebound to a different inventory ID at the same address")
	}
	configureTestEnvironment(t, &r, dev)
	if _, _, err := execute(t.Context(), ref, "alice", hash, func(string) error { return errors.New("audit unavailable") }); err == nil || d.opened != 0 {
		t.Fatal("unadmitted native attempt opened a session")
	}
	d.s.text = "hostname changed"
	if _, _, err := execute(t.Context(), ref, "alice", hash, func(string) error { return nil }); err == nil || !slices.Equal(d.s.calls, []string{"config"}) {
		t.Fatalf("drift delivered script: %v, %v", err, d.s.calls)
	}
	d.s.text = baseline
	d.s.calls = nil
	var linked string
	id, state, err := execute(t.Context(), ref, "alice", hash, func(s string) error { linked = s; return nil })
	if err != nil || id == "" || id != linked || state != "completed" || !slices.Equal(d.s.calls, []string{"config", scriptLine, "config"}) {
		t.Fatalf("receipt %q, %q, %v: calls %v, %v", id, state, err, d.s.calls, diagnostic)
	}
	if code := r.Run(t.Context(), []string{"change", "--verify", id, "--json"}); code != 0 {
		t.Fatalf("readback returned %d: %v", code, diagnostic)
	}
}

func TestScopedVerificationProjectsHistoricalAttempts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, diagnostic := testRuntime(t, d)
	wanted, other, sampled := testDevice("1"), testDevice("2"), testDevice("3")
	sampled.Name = "sampled-switch"
	other.Name = "hidden-switch"
	configureTestEnvironment(t, &r, wanted, other, sampled)
	script := filepath.Join(r.Home, "reviewed.txt")
	if err := os.WriteFile(script, []byte("description approved"), 0600); err != nil {
		t.Fatal(err)
	}
	ref := issueTestPlan(t, r, out, "deploy", "--script", script, "--snapshot", scriptSnapshot(t, &r, out, d.s.text, wanted, other, sampled), "--exclude", "id=2", "--sample", "1")
	if code := r.Run(ctx, []string{"change", "--apply", ref, "--confirm", ref, "--json"}); code != 0 {
		t.Fatalf("apply %d %s", code, diagnostic)
	}
	var doc struct{ Result attemptSummary }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	a := doc.Result
	if len(a.Targets) != 3 || a.Targets[1].Status != "filtered" || a.Targets[2].Status != "sample_limit" || d.opened != 1 {
		t.Fatalf("expected historical filtered row: %+v", a.Targets)
	}
	private := "private-other-device"
	a.Reason, a.Directory, a.CollectionID = private, private, private
	a.Artifacts = []artifact{{Device: other.ID, Path: private}}
	a.Topology = []topologyObservation{{Device: other}}
	a.Scripts = append(a.Scripts, scriptResult{Device: other})
	a.Batch = map[string]any{private: 3}
	a.Verification = &verificationReceipt{Targets: []target{{Device: other}}}
	a.Targets[0].Reason = private
	path := filepath.Join(r.env().ToolDir("operator-network"), "changes", "attempts", a.ID, "result.json")
	write := func() {
		t.Helper()
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	verify := func(allow func(string, device.Device) bool, want int) string {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		scoped := operator.Operation{}.WithDeviceAuthorization(ctx, allow)
		if code := r.Run(scoped, []string{"change", "--verify", a.ID, "--json"}); code != want {
			t.Fatalf("verify got %d, want %d: %s %s", code, want, out, diagnostic)
		}
		if strings.Contains(out.String()+diagnostic.String(), private) || strings.Contains(out.String()+diagnostic.String(), other.Name) || strings.Contains(out.String()+diagnostic.String(), sampled.Name) {
			t.Fatalf("historical row leaked: %s %s", out, diagnostic)
		}
		return out.String()
	}
	admit := func(module string, dev device.Device) bool { return module == "netops" && matchesDevice(wanted, dev) }
	deny := func(string, device.Device) bool { return false }
	before := d.opened
	if got := verify(deny, 1); !strings.Contains(got, `"status":"denied"`) || !strings.Contains(got, `"result":null`) || strings.Contains(got, a.ID) || d.opened != before {
		t.Fatalf("denied readback %s; dial count %d", got, d.opened)
	}
	got := verify(admit, 0)
	if d.opened != before+1 || !strings.Contains(got, `"verified"`) || strings.Contains(got, `"scripts"`) {
		t.Fatalf("scoped result %s; dials %d", got, d.opened)
	}
	a.State = "started"
	write()
	got = verify(admit, term.ExitUndecided)
	if d.opened != before+1 || !strings.Contains(got, `"started"`) || strings.Contains(got, `"batch"`) {
		t.Fatalf("unfinished attempt leaked metadata: %s", got)
	}
}
