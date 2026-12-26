package netops

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/lease"
	"github.com/gatework/netops/store/journal"
	leasefile "github.com/gatework/netops/store/lease"
)

func TestDeployDeviceReleasesLeaseAfterCancellation(t *testing.T) {
	t.Parallel()
	st, err := leasefile.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	locks := lease.NewManager(st, nil)
	dev := testDevice("1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dial := interruptedCollection{cancel}
	j := scriptAttempt(t)
	p := reviewedPlan{planScope: planScope{Timeout: time.Minute, Baselines: map[string]evidence.Digest{"1": evidence.DigestString("running")}}, Scripts: map[string][]string{"": {"line"}}}
	err = (Runtime{}).deployDevice(ctx, dev, p, dial, j, locks, nil, &scriptResult{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lost original cancellation: %v", err)
	}
	set, err := locks.Acquire(t.Context(), []string{lease.Key(dev)}, lease.Holder{Tool: "second"}, time.Minute)
	if err != nil {
		t.Fatalf("lease remained after cancellation: %v", err)
	}
	if err := locks.Release(t.Context(), set); err != nil {
		t.Fatal(err)
	}
}

type failingReleaseStore struct {
	lease.Store
	err error
}

func (s failingReleaseStore) Update(ctx context.Context, key string, update func(lease.Lease, bool) (lease.Lease, bool, error)) error {
	return s.Store.Update(ctx, key, func(cur lease.Lease, present bool) (lease.Lease, bool, error) {
		next, keep, err := update(cur, present)
		if err == nil && !keep {
			if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
				return cur, true, errors.New("invalid lease release deadline")
			}
			return cur, true, s.err
		}
		return next, keep, err
	})
}

func TestDeployDevicePreservesCancellationAndReleaseFailure(t *testing.T) {
	t.Parallel()
	st, err := leasefile.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	releaseErr := errors.New("release failed")
	locks := lease.NewManager(failingReleaseStore{st, releaseErr}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := reviewedPlan{planScope: planScope{Timeout: time.Minute, Baselines: map[string]evidence.Digest{"1": evidence.DigestString("running")}}, Scripts: map[string][]string{"": {"line"}}}
	j := scriptAttempt(t)
	err = (Runtime{}).deployDevice(ctx, testDevice("1"), p, interruptedCollection{cancel}, j, locks, nil, &scriptResult{})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, releaseErr) {
		t.Fatalf("lost cancellation or cleanup error: %v", err)
	}
}

func scriptAttempt(t *testing.T) *journal.Attempt {
	t.Helper()
	j, err := journal.StartAttempt(t.Context(), t.TempDir(), string(evidence.DigestString("test plan")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Error(err)
		}
	})
	return j
}
