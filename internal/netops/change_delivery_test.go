package netops

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

type afterSessionDialer struct {
	*fakeDialer
	after func()
}

func (d afterSessionDialer) Open(ctx context.Context, dev device.Device, run func(context.Context, ops.Session) error) (error, error) {
	op, closeErr := d.fakeDialer.Open(ctx, dev, run)
	d.after()
	return op, closeErr
}

// Replace a destination only after execution. The initial attempt and the
// journal remain writable, and the fault never changes the device response.
func blockReceipt(t *testing.T, r Runtime, fault string) {
	t.Helper()
	root := filepath.Join(r.env().ToolDir("operator-network"), "changes", "attempts")
	matches, err := filepath.Glob(filepath.Join(root, "*", "result.json"))
	if err != nil || len(matches) != 1 {
		t.Errorf("locate attempt: %v %v", matches, err)
		return
	}
	path := matches[0]
	switch fault {
	case "report":
		path = filepath.Join(filepath.Dir(path), "batch", "report.json")
	case "index":
		path, err = environment.Path(r.env().DataRoot(), "operator-network")
		if err != nil {
			t.Error(err)
			return
		}
	}
	if fault != "report" {
		if err := os.Rename(path, path+".orig"); err != nil {
			t.Error(err)
			return
		}
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Error(err)
	}
}

func TestApplyPreservesUncertainty(t *testing.T) {
	for _, fault := range []string{"report", "result", "index", "cancel", "cancel_before_write", "failure_before_write"} {
		t.Run(fault, func(t *testing.T) {
			d := &fakeDialer{s: &fakeSession{text: "hostname original\n"}}
			r, out, diag := testRuntime(t, d)
			script := filepath.Join(r.Home, "script")
			const command = "private command"
			if err := os.WriteFile(script, []byte(command), 0600); err != nil {
				t.Fatal(err)
			}
			snapshot := scriptSnapshot(t, &r, out, d.s.text, testDevice("1"))
			id := issueTestPlan(t, r, out, "deploy", "--script", script, "--snapshot", snapshot)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want, state := term.ExitUndecided, "incomplete"
			after := func() { blockReceipt(t, r, fault) }
			switch fault {
			case "cancel":
				after, state = cancel, "uncertain"
			case "cancel_before_write":
				d.s.text, after, state, want = "drift", cancel, "failed", term.ExitInterrupted
			case "failure_before_write":
				d.s.text, want = "drift", term.ExitError
			}
			r.Dialer = afterSessionDialer{d, after}
			code := r.Run(ctx, []string{"change", "--apply", id, "--confirm", id, "--quiet", "--json"})
			if code != want || slices.Contains(d.s.calls, command) != (want == term.ExitUndecided) {
				t.Fatalf("exit %d want %d, calls %v, stderr %s, stdout %s", code, want, d.s.calls, diag, out)
			}
			var doc struct {
				Status string
				Result attemptSummary
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Status != term.OutcomeStatus(want) ||
				doc.Result.State != state || doc.Result.Success || !validAttemptID(doc.Result.ID) || doc.Result.Plan != id {
				t.Fatalf("attempt receipt: %v, %s", err, out)
			}
			if strings.Contains(out.String()+diag.String(), command) {
				t.Fatal("exposed script in failed receipt")
			}
			if fault == "report" || fault == "index" || fault == "cancel" {
				checkLocalReceipt(t, r, doc.Result.ID, state)
			}
		})
	}
}

func checkLocalReceipt(t *testing.T, r Runtime, id, state string) {
	t.Helper()
	root := filepath.Join(r.env().ToolDir("operator-network"), "changes")
	j, summary, err := readAttempt(t.Context(), root, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if summary.State != state || summary.Success {
		t.Fatalf("local attempt state %s, success %t", summary.State, summary.Success)
	}
}
