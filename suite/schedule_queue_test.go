package suite

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/job"
)

func TestSchedulePublication(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		env := bootstrap.Environment{Name: "lab"}
		env.Collect.Modules = map[string]bootstrap.CollectionDefaults{
			"swtele": {Schedule: &bootstrap.ModuleSchedule{Enabled: true, All: true}},
			"fabric": {Schedule: &bootstrap.ModuleSchedule{Enabled: true, All: true}},
		}
		local := env.Collect.Modules["swtele"].Schedule
		local.Fast, local.Runtime = new(8*time.Minute), new(8*time.Minute)
		p, err := makeSchedule(&env, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		fast, runtime, config, fabric := p.Jobs[0], p.Jobs[1], p.Jobs[2], p.Jobs[3]
		if !fast.Next.Equal(runtime.Next) {
			t.Fatal("fixture must have coincident slots")
		}
		for _, expire := range []bool{false, true} {
			release := make(chan struct{})
			events := make(chan string, 4)
			launch := func(task collectionTask, wait bool) {
				go func() {
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					summary, err := task.runSlot(ctx, func() (string, error) {
						if wait {
							<-release
						}
						events <- task.Name
						return task.Name, nil
					})
					if err != nil && (!errors.Is(err, context.DeadlineExceeded) || summary != "publication_timeout") {
						t.Errorf("slot returned %q: %v", summary, err)
					}
					if err != nil {
						events <- summary
					}
				}()
				synctest.Wait()
			}
			launch(fast, true)
			launch(runtime, false)
			launch(config, false)
			launch(fabric, false)
			if expire {
				time.Sleep(time.Minute)
				synctest.Wait()
			}
			close(release)
			synctest.Wait()
			close(events)
			var got []string
			for e := range events {
				got = append(got, e)
			}
			want := []string{fabric.Name, fast.Name, runtime.Name, config.Name}
			if expire {
				want = []string{fabric.Name, "publication_timeout", "publication_timeout", fast.Name}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("dispatch order %v, want %v", got, want)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		summary, err := fast.runSlot(ctx, func() (string, error) { t.Fatal("cancelled job dispatched"); return "", nil })
		if summary != "publication_cancelled" || !errors.Is(err, context.Canceled) {
			t.Fatal(summary, err)
		}
		// A later slot can enter despite cancelled waiters.
		if _, err := fast.runSlot(t.Context(), func() (string, error) { return "completed", nil }); err != nil {
			t.Fatal(err)
		}
	})
}

func TestScheduleSkippedBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, summary := range []string{"publication_cancelled", "publication_timeout"} {
		h := new(attemptHistory)
		if err := h.Record(t.Context(), job.Run{Job: "swtele.fast", Summary: summary, Status: job.StatusFailed}); err != nil {
			t.Errorf("attempted to record %s: %v", summary, err)
		}
	}
}
