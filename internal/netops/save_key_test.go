package netops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/term"
)

const testSaveKey = "INC-123.4_a"

func keyedSaveFixture(t *testing.T) (Runtime, *fakeDialer, string, string) {
	t.Helper()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, _ := testRuntime(t, d)
	dev := testDevice("1")
	dev.ExecutionOwner = "cli"
	snap := scriptSnapshot(t, &r, out, d.s.text, dev)
	plan := issueTestPlan(t, r, out, "save", "--snapshot", snap)
	return r, d, plan, snap
}

func keyedApply(plan, key string) []string {
	return []string{"change", "--apply", plan, "--confirm", plan, "--quiet", "--json", "--idempotency-key", key}
}

func keyedResult(t *testing.T, r Runtime, plan string, want int) attemptSummary {
	t.Helper()
	var out, diag bytes.Buffer
	r.Out, r.Err = &out, &diag
	if code := r.Run(t.Context(), keyedApply(plan, testSaveKey)); code != want {
		t.Fatalf("exit %d want %d: %s %s", code, want, out.String(), diag.String())
	}
	var doc struct {
		Status, Operation string
		Result            attemptSummary
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Operation != "netops.change.apply" || doc.Status != term.OutcomeStatus(want) || !validAttemptID(doc.Result.ID) || doc.Result.Plan != plan || strings.Contains(out.String()+diag.String(), testSaveKey) {
		t.Fatalf("invalid receipt: %v %s %s", err, out.String(), diag.String())
	}
	return doc.Result
}

func TestSaveKeyReplaysWithoutOpeningASecondSession(t *testing.T) {
	for _, tc := range []struct {
		fault string
		code  int
		state string
	}{
		{"success", 0, "completed"},
		{"lost_output", 0, "completed"},
		{"uncertain", 4, "uncertain"},
		{"incomplete", 4, "incomplete"},
		{"stale", 1, "failed"},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			r, d, plan, _ := keyedSaveFixture(t)
			switch tc.fault {
			case "uncertain":
				d.closeErr = errors.New("lost acknowledgement")
			case "incomplete":
				r.Dialer = afterSessionDialer{d, func() { blockReceipt(t, r, "report") }}
			case "stale":
				d.s.text = "changed\n"
			case "lost_output":
				r.Out = lostOutput{}
				if code := r.Run(t.Context(), keyedApply(plan, testSaveKey)); code != term.ExitUndecided {
					t.Fatalf("lost output: %d", code)
				}
			}
			first := keyedResult(t, r, plan, tc.code)
			if first.State != tc.state {
				t.Fatalf("state %q want %q", first.State, tc.state)
			}
			second := keyedResult(t, r, plan, tc.code)
			want := []string{"config", "save"}
			if tc.fault == "stale" {
				want = want[:1]
			}
			if d.opened != 1 || !slices.Equal(d.s.calls, want) || !reflect.DeepEqual(first, second) {
				t.Fatalf("replay changed execution: %v %+v %+v", d.s.calls, first, second)
			}
		})
	}
}

func TestSaveKeyRejectsInvalidOrLinkedInvocations(t *testing.T) {
	r, d, plan, _ := keyedSaveFixture(t)
	for _, key := range []string{"", "../unsafe", "-leading", "abc def", "abc\n", strings.Repeat("x", 129)} {
		if code := r.Run(t.Context(), keyedApply(plan, key)); code != term.ExitUsage {
			t.Fatalf("invalid key: %d", code)
		}
	}
	if !validSaveKey(strings.Repeat("a", 128)) {
		t.Fatal("128 characters must be accepted")
	}
	args := keyedApply(plan, testSaveKey)
	for _, invalid := range [][]string{
		{"change", "--apply", plan, "--idempotency-key", testSaveKey},
		{"change", "--apply", plan, "--confirm", strings.Repeat("0", 64), "--idempotency-key", testSaveKey},
		{"change", "--show", plan, "--idempotency-key", testSaveKey},
		{"change", "--verify", strings.Repeat("a", 32), "--idempotency-key", testSaveKey},
		append(slices.Clone(args), "--idempotency-key", testSaveKey),
	} {
		if code := r.Run(t.Context(), invalid); code == 0 {
			t.Fatal("invalid command accepted")
		}
	}
	for _, ctx := range []context.Context{
		operator.WithManagedActor(t.Context(), "operator"),
		operator.WithCaller(t.Context(), operator.Caller{Actor: "operator"}),
		(operator.Operation{}).WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true }),
	} {
		if code := r.Run(ctx, args); code != term.ExitError {
			t.Fatalf("linked invocation: %d", code)
		}
	}
	op, _, err := OperatorCommands().Find([]string{"change"})
	if err != nil || op.Flags().Lookup("idempotency-key") != nil {
		t.Fatal("human-only flag exposed to linked operation")
	}
	r.linked = true
	if code := r.Run(t.Context(), args); code != term.ExitUsage || d.opened != 0 {
		t.Fatalf("linked use: %d opened %d", code, d.opened)
	}
}

func TestSaveKeyBindsPlanActorAndOwnership(t *testing.T) {
	r, d, plan, snap := keyedSaveFixture(t)
	original := keyedResult(t, r, plan, 0)
	out := new(bytes.Buffer)
	r.Out = out
	other := issueTestPlan(t, r, out, "save", "--snapshot", snap, "--parallel", "2")
	if other == plan || r.Run(t.Context(), keyedApply(other, testSaveKey)) == 0 {
		t.Fatal("key permitted a different plan")
	}
	dev := testDevice("1")
	for _, owner := range []string{"motor", ""} {
		dev.ExecutionOwner = owner
		configureTestEnvironment(t, &r, dev)
		if r.Run(t.Context(), keyedApply(plan, testSaveKey)) == 0 || r.Run(t.Context(), keyedApply(plan, "new")) == 0 {
			t.Fatal("ownership drift permitted a replay or new save")
		}
	}
	dev.ExecutionOwner = "cli"
	configureTestEnvironment(t, &r, dev)
	root := filepath.Join(r.env().ToolDir("operator-network"), "changes")
	st, err := store.OpenExisting(filepath.Join(root, "save-keys", string(evidence.DigestString(testSaveKey))))
	if err != nil {
		t.Fatal(err)
	}
	var b saveBinding
	if err := st.ReadJSON(t.Context(), "binding.json", 4096, &b); err != nil || b.Attempt != original.ID {
		t.Fatalf("attempt binding: %v %+v", err, b)
	}
	b.Actor = "another-user"
	if _, err := st.WriteJSON(t.Context(), "binding.json", b); err != nil {
		t.Fatal(err)
	}
	if r.Run(t.Context(), keyedApply(plan, testSaveKey)) == 0 {
		t.Fatal("different actor permitted")
	}
	if err := os.Remove(filepath.Join(st.Root(), "binding.json")); err != nil {
		t.Fatal(err)
	}
	if r.Run(t.Context(), keyedApply(plan, testSaveKey)) == 0 || d.opened != 1 {
		t.Fatalf("missing binding allowed a new execution: %d", d.opened)
	}
}

func TestSaveKeyConcurrentRepeat(t *testing.T) {
	r, d, plan, _ := keyedSaveFixture(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	first := r
	first.Out, first.Err = io.Discard, io.Discard
	first.Dialer = afterSessionDialer{d, func() {
		close(entered)
		<-resume
	}}
	done := make(chan int, 1)
	go func() { done <- first.Run(t.Context(), keyedApply(plan, testSaveKey)) }()
	select {
	case code := <-done:
		t.Fatalf("save exited early: %d", code)
	case <-entered:
	}
	code := r.Run(t.Context(), keyedApply(plan, testSaveKey))
	close(resume)
	if firstCode := <-done; code == 0 || firstCode != 0 {
		t.Fatalf("concurrent exits %d and %d", firstCode, code)
	}
	keyedResult(t, r, plan, 0)
	if d.opened != 1 || !slices.Equal(d.s.calls, []string{"config", "save"}) {
		t.Fatal(d.s.calls)
	}
}
