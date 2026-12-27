package netops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
)

type brokenProgress struct{}

func (brokenProgress) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("采集设备回显")) {
		return 0, errors.New("progress unavailable")
	}
	return len(p), nil
}

func TestExecCollectionProgress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		quiet, broken bool
		exit          int
	}{{"plain progress", false, false, 0}, {"quiet", true, false, 0}, {"diagnostic write failure", false, true, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, out, diag := testRuntime(t, &fakeDialer{s: &fakeSession{}})
			if tc.broken {
				r.Err = brokenProgress{}
			}
			args := []string{"collect", "--command", "show version", "--format", "json"}
			if tc.quiet {
				args = append(args, "--quiet")
			}
			if code := r.Run(t.Context(), args); code != tc.exit {
				t.Fatalf("exit %d: %s", code, diag.String())
			}
			var doc struct {
				Schema, Operation string
				Result            runResult
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != "netops.collect" || doc.Result.Success == tc.broken {
				t.Fatalf("result success %t, schema %q: %v", doc.Result.Success, doc.Schema, err)
			}
			if !tc.broken && (tc.quiet && diag.Len() > 0 || !tc.quiet && !strings.Contains(diag.String(), "采集设备回显 1/1")) {
				t.Fatalf("stderr %q", diag.String())
			}
		})
	}
}

type fakeSession struct {
	calls     []string
	text      string
	failWrite bool
	saveDrift bool
	reply     func(string) string
}

func (s *fakeSession) Identity() evidence.IdentityStatus { return evidence.IdentityMatched }
func (s *fakeSession) Collect(_ context.Context, commands []string, _ *budget.Budget) (capture.Capture, error) {
	var c capture.Capture
	for _, cmd := range commands {
		answer := cmd + "\r\nanswer\r\nsw#"
		if s.reply != nil {
			answer = s.reply(cmd)
		}
		c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: answer, RecordedAt: time.Now()})
	}
	return c, nil
}
func (s *fakeSession) Write(_ context.Context, c change.Command) error {
	s.calls = append(s.calls, c.Text)
	if s.failWrite {
		return failure.New(failure.CodeRejected, "fake")
	}
	return nil
}
func (s *fakeSession) Save(context.Context) (ops.SaveReceipt, error) {
	s.calls = append(s.calls, "save")
	return ops.SaveReceipt{Attempted: true, Sent: true, Confirmed: true}, nil
}
func (s *fakeSession) CheckSave(ctx context.Context, digest evidence.Digest) error {
	if !digest.Valid() || s.saveDrift {
		return failure.New(failure.CodeDrifted, "save")
	}
	return ctx.Err()
}
func (s *fakeSession) SaveReviewed(ctx context.Context, digest evidence.Digest, before func(context.Context) error) (ops.SaveReceipt, error) {
	if !digest.Valid() {
		return ops.SaveReceipt{}, errors.New("missing procedure")
	}
	if err := before(ctx); err != nil {
		return ops.SaveReceipt{}, err
	}
	return s.Save(ctx)
}
func (s *fakeSession) Config(context.Context) (string, error) {
	s.calls = append(s.calls, "config")
	return s.text, nil
}
func (s *fakeSession) CanCheckpoint() bool                      { return false }
func (s *fakeSession) Checkpoint(context.Context, string) error { return errors.New("unsupported") }
func (s *fakeSession) Rollback(context.Context, string) error   { return errors.New("unsupported") }

type fakeDialer struct {
	s        *fakeSession
	closeErr error
	opened   int
	mu       sync.Mutex
}

func (d *fakeDialer) CheckCredentials(context.Context, device.Device) error { return nil }
func (d *fakeDialer) Open(ctx context.Context, _ device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	d.mu.Lock()
	d.opened++
	d.mu.Unlock()
	return fn(ctx, d.s), d.closeErr
}
func testDevice(id string) device.Device {
	return device.Device{ID: id, Mgmt: netip.MustParseAddr("192.0.2." + id), Platform: "cisco_ios", Name: "sw" + id}
}
func testRuntime(t *testing.T, d *fakeDialer) (Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var out, diagnostic bytes.Buffer
	return Runtime{Home: t.TempDir(), Environ: map[string]string{}, In: strings.NewReader(""), Out: &out, Err: &diagnostic, Dialer: d, Source: inventory.Static{Records: []device.Device{testDevice("1")}}}, &out, &diagnostic
}
func TestBackupArchiveFailureDoesNotStartProgress(t *testing.T) {
	t.Parallel()
	dial := &fakeDialer{}
	r, _, diag := testRuntime(t, dial)
	r.Now, r.collectionRoot = time.Now, t.TempDir()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := settings{profile: &bootstrap.Environment{CacheDir: blocked}, Parallel: 1}
	dev := testDevice("1")
	res := runResult{Targets: []target{{Device: dev}}}
	err = r.backup(t.Context(), []device.Device{dev}, dial, s, options{}, st, &res)
	if err == nil || dial.opened != 0 || diag.Len() != 0 {
		t.Fatalf("archive failure: %v, dials %d, progress %q", err, dial.opened, diag)
	}
}

func TestBackupUsesCurrentBytesAndKeepsThemOnCloseFailure(t *testing.T) {
	for _, closeFailure := range []bool{false, true} {
		t.Run(map[bool]string{true: "close_failed", false: "success"}[closeFailure], func(t *testing.T) {
			d := &fakeDialer{s: &fakeSession{text: "hostname current\n! Time: now\n"}}
			if closeFailure {
				d.closeErr = errors.New("closed")
			}
			r, out, diag := testRuntime(t, d)
			dir := t.TempDir()
			code := r.Run(t.Context(), []string{"collect", "--collection-dir", dir, "--json", "--quiet"})
			if !closeFailure && code != 0 || closeFailure && code != 1 {
				t.Fatalf("code=%d %s %s", code, out, diag)
			}
			if strings.Join(d.s.calls, ",") != "config" {
				t.Fatal(d.s.calls)
			}
			entries, e := os.ReadDir(filepath.Join(dir, "v2", "runs"))
			if e != nil || len(entries) != 1 {
				t.Fatal(e, entries)
			}
			batch := filepath.Join(dir, "v2", "runs", entries[0].Name())
			body, a, _, e := readArtifact(t.Context(), batch, "192.0.2.1")
			if e != nil || string(body) != d.s.text || !a.Durable {
				t.Fatalf("%q %+v %v", body, a, e)
			}
		})
	}
}
func TestPlanAndInvalidScriptNeverDial(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{}}
	r, out, diag := testRuntime(t, d)
	if code := r.Run(t.Context(), []string{"backup", "plan", "--json"}); code != 0 {
		t.Fatalf("%d %s %s", code, out, diag)
	}
	if d.opened != 0 {
		t.Fatal("plan dialed")
	}
	if code := r.Run(t.Context(), []string{"change", "--plan", "--kind", "deploy", "--script", "/missing"}); code != 2 {
		t.Fatalf("%d", code)
	}
	if d.opened != 0 {
		t.Fatal("invalid script dialed")
	}
}

func TestTopologyApplyVerifiesConfirmedDescription(t *testing.T) {
	t.Parallel()
	const edit = "description To_peer_Gi1/0/2"
	s := &fakeSession{}
	s.reply = func(command string) string {
		switch command {
		case "show cdp neighbors detail":
			return "Device ID: peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n"
		case "show running-config":
			config := "interface GigabitEthernet1/0/1\n"
			if slices.Contains(s.calls, edit) {
				config += " " + edit + "\n"
			}
			return config + "!\n"
		default:
			return ""
		}
	}
	d := &fakeDialer{s: s}
	r, out, diag := testRuntime(t, d)
	id := issueTestPlan(t, r, out, "topology", "--live", "--select", "sw1")
	previous := d.opened
	for _, confirm := range []string{"", id[:12]} {
		if code := r.Run(t.Context(), []string{"change", "--apply", id, "--confirm", confirm}); code != 2 || d.opened != previous {
			t.Fatalf("unexpected confirmation: exit %d, dials %d", code, d.opened)
		}
	}
	out.Reset()
	diag.Reset()
	if code := r.Run(t.Context(), []string{"change", "--apply", id, "--confirm", id, "--quiet", "--json"}); code != 0 {
		t.Fatalf("confirmed apply: %d: %s %s", code, diag, out)
	}
	var doc struct{ Result attemptSummary }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, edit) || !doc.Result.Success || len(doc.Result.Targets) != 1 || doc.Result.Targets[0].Status != "succeeded" {
		t.Fatalf("writes %v, targets %+v", s.calls, doc.Result.Targets)
	}
	attempt := doc.Result.ID
	before := slices.Clone(s.calls)
	out.Reset()
	if code := r.Run(t.Context(), []string{"change", "--verify", attempt, "--quiet", "--json"}); code != 0 || !slices.Equal(before, s.calls) {
		t.Fatalf("verify wrote commands, or failed: %v %s", code, out)
	}
	id = issueTestPlan(t, r, out, "topology", "--offline")
	s.reply = func(cmd string) string {
		if cmd == "show cdp neighbors detail" {
			return "Device ID: recabled\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n"
		}
		return "interface GigabitEthernet1/0/1\n description To_peer_Gi1/0/2\n!\n"
	}
	out.Reset()
	if code := r.Run(t.Context(), []string{"change", "--apply", id, "--confirm", id, "--quiet", "--json"}); code != 1 || !slices.Equal(before, s.calls) {
		t.Fatalf("applied despite a changed neighbor: %v %s", code, out)
	}

}
func TestExecRejectsWriteBeforeDial(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{}}
	r, _, _ := testRuntime(t, d)
	if code := r.Run(t.Context(), []string{"collect", "--command", "reload"}); code == 0 {
		t.Fatal("accepted unsafe command")
	}
	if d.opened != 0 {
		t.Fatal("unsafe command dialed")
	}
}
func TestScriptThresholdDoesNotStartRemainingDevices(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n", failWrite: true}}
	r, out, _ := testRuntime(t, d)
	r.Source = inventory.Static{Records: []device.Device{testDevice("1"), testDevice("2"), testDevice("3")}}
	script := filepath.Join(t.TempDir(), "cmds")
	if e := os.WriteFile(script, []byte("configure terminal\n"), 0600); e != nil {
		t.Fatal(e)
	}
	id := issueTestPlan(t, r, out, "deploy", "--script", script, "--snapshot", scriptSnapshot(t, &r, out, d.s.text, testDevice("1"), testDevice("2"), testDevice("3")), "--parallel", "1", "--stop-after-failures", "1")
	out.Reset()
	if code := r.Run(t.Context(), []string{"change", "--apply", id, "--confirm", id, "--quiet", "--json"}); code != 4 {
		t.Fatalf("%d", code)
	}
	if d.opened != 1 {
		t.Fatalf("opened %d", d.opened)
	}
	var doc struct {
		Result struct {
			Targets []target
			Batch   struct{ Counts map[string]int }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	counts := doc.Result.Batch.Counts
	if counts["failed"] != 1 || counts["skipped"] != 2 || len(doc.Result.Targets) != 3 {
		t.Fatalf("batch counts %v, targets %v", counts, doc.Result.Targets)
	}
	for i, status := range []string{"uncertain", "skipped", "skipped"} {
		if doc.Result.Targets[i].Status != status {
			t.Fatalf("target %d: got %q, want %q", i, doc.Result.Targets[i].Status, status)
		}
	}
}
func TestArtifactTamperingIsRejected(t *testing.T) {
	st, e := store.NewBatch(t.TempDir(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	r := runResult{Operation: "backup.run", Targets: []target{{Device: testDevice("1")}}, Artifacts: []artifact{{Device: "1", Path: "config.txt", SHA256: strings.Repeat("0", 64), Bytes: 3, Durable: true}}}
	if _, e = st.WriteJSON(t.Context(), "report.json", map[string]any{"schema": "netops/v1", "generated": time.Now(), "result": r}); e != nil {
		t.Fatal(e)
	}
	if _, e = st.Write(t.Context(), "config.txt", []byte("bad")); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = readArtifact(t.Context(), st.Root(), "192.0.2.1"); e == nil {
		t.Fatal("tampered artifact accepted")
	}
}

func TestEmptyAndUnmatchedInputsNeverDial(t *testing.T) {
	for _, args := range [][]string{{"exec", "plan"}, {"change", "--apply", "--yes"}, {"change", "--plan", "--kind", "deploy"}} {
		d := &fakeDialer{s: &fakeSession{}}
		r, _, _ := testRuntime(t, d)
		if code := r.Run(t.Context(), args); code != 2 {
			t.Fatalf("%v code=%d", args, code)
		}
		if d.opened != 0 {
			t.Fatal("empty input dialed")
		}
	}
}
func TestMixedAddressRangeCannotSelectAll(t *testing.T) {
	if _, err := addressRanges([]string{"192.0.2.1-::ffff:192.0.2.2"}); err == nil {
		t.Fatal("invalid range accepted")
	}
}
func TestInvalidExportCannotSaveOrDial(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{}}
	r, _, _ := testRuntime(t, d)
	code := r.Run(t.Context(), []string{"backup", "remote", "--server", "192.0.2.9", "--remote-username", "backup", "--save", "--yes"})
	if code == 0 || d.opened != 0 || len(d.s.calls) != 0 {
		t.Fatalf("code=%d calls=%v opened=%d", code, d.s.calls, d.opened)
	}
}
func TestConfigShowRejectsCredentialURL(t *testing.T) {
	for _, raw := range []string{"https://user:secret@example.invalid", "https://example.invalid?token=secret", "ssh://user:secret@example.invalid/srv/tftp"} {
		r, out, diag := testRuntime(t, &fakeDialer{s: &fakeSession{}})
		key := "ND_URL"
		if strings.HasPrefix(raw, "ssh:") {
			key = "NETOPS_TFTP_ROOT"
		}
		r.Environ[key] = raw
		if code := r.Run(t.Context(), []string{"settings", "show"}); code != 2 {
			t.Fatalf("%s code=%d", key, code)
		}
		if strings.Contains(out.String()+diag.String(), "secret") {
			t.Fatal("URL secret leaked")
		}
	}
}

func TestApplySettlementOverwritesDiscoveryStatuses(t *testing.T) {
	result := runResult{Success: true, Targets: []target{{Device: testDevice("1"), Status: "succeeded"}, {Device: testDevice("2"), Status: "succeeded"}}}
	settleTopology(&result, ops.DeployReport{Pending: []device.Device{testDevice("2")}, Waves: []ops.WaveReport{{Outcomes: []ops.Outcome{{Device: testDevice("1"), Record: apply.Record{Status: apply.StatusUncertain, Failure: failure.CodeRejected}}}}}})
	if result.Success || result.Targets[0].Status != "uncertain" || result.Targets[1].Status != "not_started" {
		t.Fatalf("%+v", result)
	}
}

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, errors.New("broken output") }
func TestProgressOutputFailureLowersPersistedSuccess(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1"}}
	r, _, _ := testRuntime(t, d)
	r.Err = brokenOutput{}
	dir := t.TempDir()
	if code := r.Run(t.Context(), []string{"collect", "--collection-dir", dir}); code != 1 {
		t.Fatalf("code=%d", code)
	}
	entries, e := os.ReadDir(filepath.Join(dir, "v2", "runs"))
	if e != nil || len(entries) != 1 {
		t.Fatal(e)
	}
	body, e := os.ReadFile(filepath.Join(dir, "v2", "runs", entries[0].Name(), "report.json"))
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(body), `"success": false`) {
		t.Fatal("report claimed success after progress failure")
	}
}

func TestInvalidExclusionsStopBeforeDeploy(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{}}
	r, out, diag := testRuntime(t, d)
	script := filepath.Join(r.Home, "commands")
	if err := os.WriteFile(script, []byte("show clock\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"name", "model"} {
		out.Reset()
		diag.Reset()
		args := []string{"change", "--plan", "--kind", "deploy", "--script", script, "--" + field + "-match", "glob", "--exclude-" + field, "["}
		if code := r.Run(t.Context(), args); code != 2 || d.opened != 0 || out.Len() != 0 || !strings.Contains(diag.String(), "--"+field+"-match") {
			t.Fatalf("%v: exit %d, dials %d, stderr %s", args, code, d.opened, diag)
		}

	}
}

func (s *fakeSession) ConfigCapture(ctx context.Context) (string, capture.Capture, error) {
	text, err := s.Config(ctx)
	return text, capture.Capture{Outputs: []capture.Output{{Command: "config", Raw: text, RecordedAt: time.Now()}}}, err
}
