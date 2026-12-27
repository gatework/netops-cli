package netops

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/term"
)

type lostOutput struct{}

func (lostOutput) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestSaveIsAReviewedChange(t *testing.T) {
	for _, fault := range []string{"success", "stale", "short_write", "close", "journal"} {
		t.Run(fault, func(t *testing.T) {
			d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
			r, out, diag := testRuntime(t, d)
			snap := scriptSnapshot(t, &r, out, d.s.text, testDevice("1"))
			plan := issueTestPlan(t, r, out, "save", "--snapshot", snap)
			if d.opened != 0 {
				t.Fatal("planning opened a session")
			}
			args := []string{"change", "--apply", plan, "--quiet", "--json"}
			if code := r.Run(t.Context(), args); code != 2 || d.opened != 0 {
				t.Fatalf("missing confirmation: %d", code)
			}
			out.Reset()
			want := 0
			switch fault {
			case "short_write":
				r.Out = lostOutput{}
				want = 4
			case "close":
				d.closeErr = errors.New("close")
				want = 4
			case "journal":
				r.Dialer = afterSessionDialer{d, func() { blockReceipt(t, r, "report") }}
				want = 4
			case "stale":
				d.s.text = "other\n"
				want = 1
			}
			if code := r.Run(t.Context(), append(args, "--confirm", plan)); code != want {
				t.Fatalf("status %d want %d %s %s", code, want, diag, out)
			}
			if fault == "stale" {
				if !slices.Equal(d.s.calls, []string{"config"}) {
					t.Fatal(d.s.calls)
				}
				return
			}
			if !slices.Equal(d.s.calls, []string{"config", "save"}) {
				t.Fatal(d.s.calls)
			}
			if fault == "short_write" {
				if !strings.Contains(diag.String(), "执行 ID") {
					t.Fatal(diag)
				}
				return
			}
			var doc struct {
				Schema, Operation, Status string
				Result                    attemptSummary
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != term.OperationSchema || doc.Status != term.OutcomeStatus(want) || !validAttemptID(doc.Result.ID) {
				t.Fatal(err, out)
			}
			if want != 0 {
				return
			}
			receipt := doc.Result.Scripts[0].Persistence
			if receipt == nil || !receipt.Confirmed || receipt.StartupVerified {
				t.Fatalf("inaccurate persistence claim: %+v", receipt)
			}
			out.Reset()
			if code := r.Run(t.Context(), []string{"change", "--verify", doc.Result.ID, "--json"}); code != 0 || !strings.Contains(out.String(), "running_verified") || !slices.Equal(d.s.calls, []string{"config", "save", "config"}) {
				t.Fatalf("%d %v %s", code, d.s.calls, out)
			}
		})
	}
}

func TestRetiredSavePathsNeverDial(t *testing.T) {
	for _, args := range [][]string{{"backup", "save"}, {"backup", "tftp", "--save"}, {"backup", "remote", "--save"}} {
		d := &fakeDialer{s: &fakeSession{}}
		r, out, _ := testRuntime(t, d)
		if code := r.Run(t.Context(), append(args, "--yes", "--json")); code != 2 || !strings.Contains(out.String(), "use_change_plan_kind_save") || d.opened != 0 {
			t.Fatalf("%v %d %s", args, code, out)
		}
	}
}

func TestRejectedChangeKeepsReviewedOperation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		op   string
	}{
		{[]string{"change", "--plan", "--kind", "save"}, "netops.change.plan.save"},
		{[]string{"change", "--plan", "--kind", "private-value"}, "netops.change.plan"},
		{[]string{"change", "--apply", "private-value"}, "netops.change.apply"},
	} {
		d := &fakeDialer{s: &fakeSession{}}
		r, out, diag := testRuntime(t, d)
		code := r.Run(t.Context(), append(tc.args, "--json"))
		var doc struct{ Status, Operation string }
		if code != term.ExitUsage || d.opened != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Status != "invalid" || doc.Operation != tc.op || strings.Contains(out.String()+diag.String(), "private-value") {
			t.Fatalf("%v %d: %s %s", tc.args, code, out, diag)
		}
	}
}
