package netops

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
)

type collectionBudgetDialer struct {
	seen atomic.Pointer[budget.Budget]
}

func (*collectionBudgetDialer) CheckCredentials(context.Context, device.Device) error { return nil }
func (d *collectionBudgetDialer) Open(ctx context.Context, _ device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	d.seen.Store(budget.FromContext(ctx))
	return fn(ctx, &fakeSession{text: "hostname sw1\n"}), nil
}

func TestForegroundCollectionAdmission(t *testing.T) {
	t.Parallel()
	commands := filepath.Join(t.TempDir(), "commands.txt")
	if err := os.WriteFile(commands, []byte("show version\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                     string
		args                     []string
		hostLimit, targets, want int
	}{
		{"backup from environment", nil, 0, 6, 5},
		{"read commands capped by selection", []string{"--parallel", "50", "--command", "show version"}, 0, 6, 6},
		{"50 active devices", []string{"--parallel", "50"}, 0, 51, 50},
		{"read commands file", []string{"--commands-file", commands}, 0, 6, 5},
		{"outer worker ceiling", []string{"--parallel", "50"}, 2, 6, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, _, diag := testRuntime(t, nil)
			var d collectionBudgetDialer
			r.ForegroundCollection = true
			r.Dialer = &d
			r.Environ["NETOPS_PARALLEL"] = "5"
			var targets []device.Device
			for i := 1; i <= tc.targets; i++ {
				targets = append(targets, testDevice(strconv.Itoa(i)))
			}
			r.Source = inventory.Static{Records: targets}
			ctx := operator.WithParallelLimit(t.Context(), tc.hostLimit)
			code := r.Run(ctx, append([]string{"collect", "--all", "--quiet"}, tc.args...))
			b := d.seen.Load()
			if code != 0 || b == nil {
				t.Fatalf("expected budgeted collection, exit %d: %s", code, diag)
			}
			addr := netip.MustParseAddr("192.0.2.1")
			for i := 0; i <= tc.want; i++ {
				_, release, err := b.TryAcquire(t.Context(), addr, 64<<20)
				addr = addr.Next()
				if err == nil {
					defer release()
				}
				if (err == nil) != (i < tc.want) {
					t.Fatalf("dialogue %d, want capacity %d: %v", i+1, tc.want, err)
				}
			}
		})
	}
}

func TestForegroundCollectionRefusesMixedCommandsBeforeDial(t *testing.T) {
	t.Parallel()
	commands := filepath.Join(t.TempDir(), "commands.txt")
	if err := os.WriteFile(commands, []byte("show version\nconfigure terminal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &fakeDialer{s: &fakeSession{}}
	r, _, diag := testRuntime(t, d)
	r.ForegroundCollection = true
	code := r.Run(t.Context(), []string{"collect", "--commands-file", commands, "--parallel", "50"})
	if code == 0 || d.opened != 0 {
		t.Fatalf("mixed command file, exit %d, dials %d: %s", code, d.opened, diag)
	}
}
