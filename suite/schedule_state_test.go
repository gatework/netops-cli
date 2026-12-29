package suite

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/runs"
)

const scheduleTestJob = "netops.running_config"

func testScheduleHistory(t *testing.T, dir, selection string, retry time.Duration) *attemptHistory {
	t.Helper()
	p := schedulePlan{dir: dir, Jobs: []collectionTask{{Name: scheduleTestJob, scope: evidence.DigestString(selection), retry: retry, bound: time.Minute}}}
	h, err := p.attempts()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestScheduleUpgradeAndRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	h := testScheduleHistory(t, dir, "private:A", time.Hour)
	name := scheduleTestJob
	v1, err := runs.OpenDir(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, summary := range []string{"exit_1", "scope-v1:" + string(h.tasks[name].scope) + ":exit_2"} {
		if err := v1.Record(ctx, job.Run{Job: name, Finished: now, Status: job.StatusFailed, Summary: summary}); err != nil {
			t.Fatal(err)
		}
	}
	original, err := h.st.Read(ctx, store.Name(name)+".json", 0)
	if err != nil {
		t.Fatal(err)
	}
	last, err := h.Last(ctx, name, 0)
	if err != nil || len(last) != 1 || last[0].Summary != "exit_2" {
		t.Fatal(last, err)
	}
	if err := h.begin(ctx, name, now); !errors.Is(err, errScheduleBackoff) {
		t.Fatal(err)
	}
	if _, err := h.st.Read(ctx, scheduleFile(name), 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("read or suppression migrated v1: %v", err)
	}
	if err := h.begin(ctx, name, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := h.Record(ctx, job.Run{Job: name, Finished: now.Add(time.Hour), Status: job.StatusSucceeded, Summary: "completed"}); err != nil {
		t.Fatal(err)
	}
	body, err := h.st.Read(ctx, scheduleFile(name), 0)
	if err != nil || bytes.Contains(body, []byte("scope-v1:")) || bytes.Contains(body, []byte("private:A")) {
		t.Fatal("bad v2 encoding", err)
	}
	last, err = h.Last(ctx, name, 0)
	if err != nil || len(last) != 2 || last[1].Status != job.StatusSucceeded || last[0].Summary != "exit_2" {
		t.Fatal(last, err)
	}
	unchanged, err := h.st.Read(ctx, store.Name(name)+".json", 0)
	if err != nil || !bytes.Equal(original, unchanged) {
		t.Fatal("migration rewrote legacy state", err)
	}
	oldRows, err := v1.Last(ctx, name, 0)
	if err != nil || len(oldRows) != 2 || oldRows[0].Summary != "exit_1" {
		t.Fatal("old reader failed after rollback", err)
	}
}

func TestScheduleBackoff(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	h := testScheduleHistory(t, dir, "A", time.Hour)
	other := testScheduleHistory(t, dir, "B", time.Minute)
	name := scheduleTestJob
	now := time.Now().UTC()
	failed := job.Run{Job: name, Finished: now, Status: job.StatusFailed, Summary: "exit_1"}
	if err := h.Record(ctx, failed); err != nil {
		t.Fatal(err)
	}
	for i := range runs.DefaultKeep + 1 {
		if err := other.Record(ctx, job.Run{Job: name, Finished: now.Add(time.Duration(i) * time.Second), Status: job.StatusSucceeded, Summary: "completed"}); err != nil {
			t.Fatal(err)
		}
	}
	restart := testScheduleHistory(t, dir, "A", time.Hour)
	last, err := restart.Last(ctx, name, 1)
	if err != nil || len(last) != 1 || last[0].Summary != "exit_1" {
		t.Fatal("active failure evicted", last, err)
	}
	if err := restart.begin(ctx, name, now.Add(time.Hour-time.Nanosecond)); !errors.Is(err, errScheduleBackoff) {
		t.Fatal("cooldown lost", err)
	}
	if err := restart.Record(ctx, job.Run{Job: name, Summary: "backoff"}); err != nil {
		t.Fatal(err)
	}
	if err := restart.begin(ctx, name, now.Add(time.Hour)); err != nil {
		t.Fatal("suppression extended cooldown", err)
	}
	if err := restart.Record(ctx, job.Run{Job: name, Finished: now.Add(time.Hour), Status: job.StatusSucceeded, Summary: "completed"}); err != nil {
		t.Fatal(err)
	}
	if err := h.begin(ctx, name, now.Add(time.Hour)); err != nil {
		t.Fatal("success retained failure", err)
	}
}

func TestScheduleRetryOverrideAndOrdering(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	h := testScheduleHistory(t, dir, "A", time.Hour)
	other := testScheduleHistory(t, dir, "B", time.Minute)
	name := scheduleTestJob
	now := time.Now().UTC()
	for _, r := range []job.Run{
		{Job: name, Finished: now, Status: job.StatusFailed, Summary: "exit_1"},
		{Job: name, Finished: now.Add(-time.Minute), Status: job.StatusSucceeded, Summary: "completed"},
	} {
		if err := h.Record(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := other.Record(ctx, job.Run{Job: name, Finished: now.Add(time.Second), Status: job.StatusSucceeded, Summary: "completed"}); err != nil {
		t.Fatal(err)
	}
	for n, size := range map[int]int{0: 2, 1: 1, 3: 2} {
		last, err := h.Last(ctx, name, n)
		if err != nil || len(last) != size || last[size-1].Summary != "exit_1" || size > 1 && last[0].Status != job.StatusSucceeded {
			t.Fatal(last, err)
		}
	}
	shorter := testScheduleHistory(t, dir, "A", time.Second)
	if err := shorter.begin(ctx, name, now.Add(time.Second)); err != nil {
		t.Fatal("explicit shorter retry ignored", err)
	}
}

func TestScheduleFullGuards(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	h := testScheduleHistory(t, dir, "new", time.Minute)
	name := scheduleTestJob
	now := time.Now().UTC()
	s, err := h.load(ctx, h.tasks[name])
	if err != nil {
		t.Fatal(err)
	}
	for i := range runs.DefaultKeep {
		s.Guards[evidence.DigestString(fmt.Sprint(i))] = retryGuard{Until: now.Add(time.Hour)}
	}
	if _, err := h.st.WriteJSON(ctx, scheduleFile(name), s); err != nil {
		t.Fatal(err)
	}
	if err := h.begin(ctx, name, now); !errors.Is(err, errScheduleBackoff) {
		t.Fatal("new scope evicted an active guard", err)
	}
	if err := h.begin(ctx, name, now.Add(time.Hour)); err != nil {
		t.Fatal("expired guards blocked recovery", err)
	}
	got, err := h.load(ctx, h.tasks[name])
	if err != nil || len(got.Guards) != 1 || got.Guards[h.tasks[name].scope].Until.IsZero() {
		t.Fatal(got, err)
	}
}

func TestScheduleStateFailureAndRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	h := testScheduleHistory(t, dir, "A", time.Minute)
	name := scheduleTestJob
	now := time.Now().UTC()
	if err := h.begin(ctx, name, now); err != nil {
		t.Fatal(err)
	}
	restarted := testScheduleHistory(t, dir, "A", time.Minute)
	proc, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	h.stop = cancel
	// Break the final write while leaving the original reservation intact.
	path := filepath.Join(dir, scheduleFile(name))
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := h.Record(ctx, job.Run{Job: name, Finished: now, Status: job.StatusSucceeded, Summary: "completed"}); err == nil || context.Cause(proc) == nil {
		t.Fatal("failed completion was silently accepted", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if err := restarted.begin(ctx, name, now.Add(2*time.Minute)); !errors.Is(err, errScheduleBackoff) {
		t.Fatal("lost pending attempt", err)
	}
	if err := restarted.begin(ctx, name, now.Add(2*time.Minute+scheduleStopDelay)); err != nil {
		t.Fatal(err)
	}
}

func TestScheduleRejectInvalidState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := testScheduleHistory(t, t.TempDir(), "A", time.Minute)
	for _, body := range []string{
		`null`, `{`,
		`{"version":3,"job":"netops.running_config","attempts":[],"guards":{}}`,
		`{"version":2,"job":"wrong","attempts":[],"guards":{}}`,
		`{"version":2,"job":"netops.running_config","attempts":[],"guards":{"raw":{"until":"2026-01-01T00:00:00Z"}}}`,
		`{"version":2,"job":"netops.running_config","attempts":[],"guards":{},"extra":1}`,
	} {
		if _, err := h.st.Write(ctx, scheduleFile(scheduleTestJob), []byte(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Last(ctx, scheduleTestJob, 1); err == nil {
			t.Fatal("read accepted invalid history", body)
		}
		if err := h.begin(ctx, scheduleTestJob, time.Now()); err == nil {
			t.Fatal("dispatched despite corrupt history", body)
		}
		still, err := h.st.Read(ctx, scheduleFile(scheduleTestJob), 0)
		if err != nil || string(still) != body {
			t.Fatal("invalid history overwritten", err)
		}
	}
}

func TestScheduleCancelledDispatch(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	name := scheduleTestJob
	h := testScheduleHistory(t, dir, "A", time.Minute)
	now := time.Now().UTC()
	spec, err := job.Aligned(time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	j := job.Job{Name: name, Spec: spec, Run: func(ctx context.Context) (string, error) {
		if err := h.begin(ctx, name, now); err != nil {
			return "", err
		}
		cancel()
		return "", ctx.Err()
	}}
	s, err := job.NewScheduler([]job.Job{j}, job.Options{History: h, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if r := s.RunNow(ctx, j); r.Status != job.StatusCancelled {
		t.Fatal(r)
	}
	restart := testScheduleHistory(t, dir, "A", time.Minute)
	last, err := restart.Last(t.Context(), name, 1)
	if err != nil || len(last) != 1 || last[0].Status != job.StatusCancelled {
		t.Fatal(last, err)
	}
	if err := restart.begin(t.Context(), name, now); !errors.Is(err, errScheduleBackoff) {
		t.Fatal("restarted immediately after cancellation", err)
	}
	if err := restart.begin(t.Context(), name, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}
