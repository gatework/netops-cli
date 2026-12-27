package suite_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/budget"
)

func TestNestedServiceLimitsPreserveOuterBudget(t *testing.T) {
	t.Parallel()
	var limits suite.ServiceLimits
	outer, err := budget.New(budget.Limits{Request: 5})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel, err := limits.Request(budget.WithContext(t.Context(), outer))
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	var charged atomic.Int32
	var wg sync.WaitGroup
	host := netip.MustParseAddr("192.0.2.1")
	for range 20 {
		wg.Go(func() {
			inner, err := limits.Local(ctx)
			if err != nil || budget.FromContext(inner) != outer {
				t.Error("replaced outer budget")
				return
			}
			sub, finish := budget.Track(inner, host)
			if outer.Charge(sub, host, 1) == nil {
				if err := finish(1); err != nil {
					t.Error("double debit", err)
				}
				charged.Add(1)
			}
		})
	}
	wg.Wait()
	if charged.Load() != 5 {
		t.Fatalf("charged %d responses", charged.Load())
	}
	cancel()
	if _, _, err := outer.Acquire(ctx, host, 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	other, err := limits.Local(t.Context())
	if err != nil || budget.FromContext(other) == nil || budget.FromContext(other) == outer {
		t.Fatal("budget shared across requests")
	}
}
