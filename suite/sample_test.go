package suite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/disk"
)

func TestSampleSlots(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		want  []string
		state string
	}{
		{"normal", time.Second, []string{"collected", "collected", "collected"}, "completed"},
		{"delayed", 7 * time.Minute, []string{"timeout", "missed", "collected"}, "incomplete"},
		{"busy", time.Second, []string{"busy", "collected", "collected"}, "incomplete"},
		{"reused", time.Second, []string{"collected", "reused", "reused"}, "incomplete"},
		{"drift", 0, []string{"scope_changed"}, "scope_changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var r sampleReceipt
				calls := 0
				err := r.drive(t.Context(), func(ctx context.Context) (string, string) {
					calls++
					if calls == 1 {
						time.Sleep(tc.delay)
					}
					switch tc.name {
					case "drift":
						return "scope_changed", ""
					case "busy":
						if calls == 1 {
							return "busy", ""
						}
					case "reused":
						return "collected", "same"
					}
					return "collected", fmt.Sprint(calls)
				}, func() error { return nil })
				var states []string
				for i, s := range r.Slots {
					if !s.Scheduled.Equal(r.Started.Add(time.Duration(i) * sampleInterval)) {
						t.Fatal("drifting schedule")
					}
					states = append(states, s.State)
				}
				if err != nil || !slices.Equal(states, tc.want) || r.State != tc.state {
					t.Fatalf("got %+v %v", r, err)
				}
				if tc.name != "drift" && time.Since(r.Started) != 15*time.Minute {
					t.Fatal("unexpected deadline")
				}
			})
		})
	}
}

func TestSampleCancelAndWriteFailure(t *testing.T) {
	for _, abort := range []bool{false, true} {
		var r sampleReceipt
		r.Module = "swtele"
		r.Digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		err := r.drive(ctx, func(context.Context) (string, string) { calls++; cancel(); return "scope_changed", "" }, func() error {
			if abort {
				return disk.ErrUnsafe
			}
			return nil
		})
		if abort && (calls != 0 || !errors.Is(err, disk.ErrUnsafe)) {
			t.Fatalf("ran without receipt %v", err)
		}
		if !abort && (calls != 1 || !errors.Is(err, context.Canceled) || r.State != "cancelled" || !r.valid()) {
			t.Fatalf("ignored cancellation %v", err)
		}
	}
}

func TestSampleReadOnlyAndDrift(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_MODULE", "netops")
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	cfg := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "gatework.yml"), "layout_version: 4\n")
	write(filepath.Join(cfg, "environment.yml"), "inventory: devices.yml\n")
	inventory := filepath.Join(cfg, "devices.yml")
	devices := "devices:\n  - {id: edge1, mgmt: 127.0.0.1, platform: cisco_nxos}\n  - {id: edge2, mgmt: 127.0.0.2, platform: cisco_nxos}\n"
	write(inventory, devices)
	ctx := t.Context()
	req := samplePlan{Module: "swtele", Ticket: "T-1", Devices: []string{"edge2", "edge1"}}
	p, err := req.resolve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(req.Devices)
	q, err := req.resolve(ctx)
	if err != nil || !p.Digest.Valid() || p.Digest != q.Digest {
		t.Fatal("unstable selection", err)
	}
	if _, err := os.Stat(p.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview created state")
	}
	for _, ids := range [][]string{nil, {"*"}, {"all"}, {"edge1", "edge1"}, {"a", "b", "c", "d", "e"}, {"edge1", "unknown"}} {
		req.Devices = ids
		if _, err := req.resolve(ctx); err == nil {
			t.Fatalf("accepted scope %v", ids)
		}
	}
	write(inventory, "devices: [{id: edge1, mgmt: 127.0.0.3, platform: cisco_nxos}]\n")
	if err := p.recheck(ctx); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("accepted drift: %v", err)
	}
	write(inventory, devices)
	profile, _, err := sampleProfile(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(cfg, "environment.yml"), "inventory: devices.yml\nssh: {port: 2222}\n")
	_, _, err = bootstrap.BeginRefresh(bootstrap.WithScheduledRefresh(ctx, p.recheck), profile, "swtele", 1, false)
	if !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("accepted port drift: %v", err)
	}
	_, done, err := bootstrap.BeginRefresh(ctx, profile, "swtele", 1, false)
	if err != nil {
		t.Fatalf("guard leaked lock: %v", err)
	}
	done()
}

func TestSampleUntrustedReceipt(t *testing.T) {
	r := sampleReceipt{Module: "fabric", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Started: time.Now(), State: "completed"}
	r.Deadline = r.Started.Add(sampleInterval * sampleRounds)
	for i := range sampleRounds {
		if r.valid() {
			t.Fatal("early completion")
		}
		r.Slots = append(r.Slots, sampleSlot{State: "collected", Collection: fmt.Sprintf("fabric-batch-%d", i), Scheduled: r.Started.Add(time.Duration(i) * sampleInterval)})
	}
	if !r.valid() {
		t.Fatal("lost valid receipt")
	}
	for _, bad := range []sampleSlot{
		{State: "collected", Collection: r.Slots[0].Collection, Scheduled: r.Slots[1].Scheduled},
		{State: "collected", Collection: "swtele-batch", Scheduled: r.Slots[1].Scheduled},
		{State: "collected", Collection: "fabric-batch", Scheduled: r.Slots[0].Scheduled},
		{State: "unknown", Scheduled: r.Slots[1].Scheduled},
		{State: "collected", Collection: "fabric-unsafe\n", Scheduled: r.Slots[1].Scheduled},
	} {
		r.Slots[1] = bad
		if r.valid() {
			t.Fatal("accepted invalid completion")
		}
	}
}
