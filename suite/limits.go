package suite

import (
	"context"
	"sync"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/budget"
)

// ServiceLimits applies the operator service defaults to a family of requests.
// Share one value across transports and dialers. The zero value is ready for use.
// Do not copy it after first use.
type ServiceLimits struct {
	once sync.Once
	pool *connector.Limiter
	err  error
}

// Request shares connection admission while accounting for each request's
// output separately. On success the caller must always call cancel.
func (s *ServiceLimits) Request(ctx context.Context) (context.Context, context.CancelFunc, error) {
	s.once.Do(func() { s.pool, s.err = connector.NewLimiter(16, 2) })
	if s.err != nil {
		return nil, nil, s.err
	}
	b, err := budget.New(budget.Limits{})
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	return budget.WithContext(connector.WithLimiter(ctx, s.pool), b), cancel, nil
}
