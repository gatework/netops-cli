package suite

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/disk"
)

type sampleSlot struct {
	Scheduled  time.Time `json:"scheduled_at"`
	State      string    `json:"state"`
	Collection string    `json:"collection_id,omitempty"`
}
type sampleReceipt struct {
	ID          string          `json:"id"`
	Environment string          `json:"environment"`
	Module      string          `json:"module"`
	Digest      evidence.Digest `json:"digest"`
	Started     time.Time       `json:"started_at"`
	Deadline    time.Time       `json:"deadline"`
	State       string          `json:"state"`
	Slots       []sampleSlot    `json:"slots"`
}

var sampleID = regexp.MustCompile("^[a-f0-9]{32}$")

func (r *sampleReceipt) valid() bool {
	if sampleDimensions(r.Module) == nil || !r.Digest.Valid() || r.Started.IsZero() || r.Deadline.Sub(r.Started) != sampleInterval*sampleRounds || r.Slots == nil || len(r.Slots) > sampleRounds {
		return false
	}
	ok := true
	seen := map[string]bool{}
	for i, s := range r.Slots {
		if !s.Scheduled.Equal(r.Started.Add(time.Duration(i) * sampleInterval)) {
			return false
		}
		if s.Collection != "" {
			if !strings.HasPrefix(s.Collection, r.Module+"-") || !sampleToken.MatchString(s.Collection) || seen[s.Collection] != (s.State == "reused") {
				return false
			}
			seen[s.Collection] = true
		}
		switch s.State {
		case "collected", "reused":
			if s.Collection == "" {
				return false
			}
		case "missed", "unpublished":
			if s.Collection != "" {
				return false
			}
		case "scope_changed", "cancelled":
			if i != len(r.Slots)-1 || r.State != s.State {
				return false
			}
		case "busy", "failed", "timeout", "incomplete":
		default:
			return false
		}
		ok = ok && s.State == "collected"
	}
	switch r.State {
	case "completed":
		return len(r.Slots) == sampleRounds && ok
	case "incomplete":
		return len(r.Slots) == sampleRounds && !ok
	case "running", "cancelled":
		return true
	case "scope_changed":
		return len(r.Slots) > 0 && r.Slots[len(r.Slots)-1].State == "scope_changed"
	}
	return false
}

func readSample(ctx context.Context, env, id string) (sampleReceipt, error) {
	var r sampleReceipt
	if !sampleID.MatchString(id) {
		return r, operator.ErrArguments
	}
	profile, dir, err := sampleProfile(ctx, env)
	if err != nil {
		return r, err
	}
	path := filepath.Join(dir, id+".json")
	if err = bootstrap.CheckManagedPath(profile.Paths.Dir, path); err != nil {
		return r, err
	}
	body, _, err := disk.ReadFile(ctx, path, 16384)
	if err != nil {
		return r, err
	}
	if json.Unmarshal(body, &r) != nil || r.ID != id || r.Environment != profile.Name || !r.valid() {
		return sampleReceipt{}, disk.ErrUnsafe
	}
	if r.State == "running" && !time.Now().Before(r.Deadline) {
		r.State = "interrupted"
	}
	return r, nil
}

func (p samplePlan) recheck(ctx context.Context) error {
	profile, dir, err := sampleProfile(ctx, p.Environment)
	if err != nil || dir != p.dir || profile.Name != p.Environment || profile.SSH != p.ssh {
		return operator.ErrDenied
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return err
	}
	var targets []device.Device
	for _, id := range p.Devices {
		d, ok := inv.Lookup(id)
		if !ok {
			return operator.ErrDenied
		}
		targets = append(targets, d)
	}
	return p.guard(targets)
}

func (p samplePlan) collect(ctx context.Context) (string, string) {
	ctx = bootstrap.ReloadRoot(ctx)
	checked, err := p.resolve(ctx)
	if err != nil || checked.Digest != p.Digest {
		return "scope_changed", ""
	}
	ctx = collection.WithTargetGuard(ctx, p.guard)
	ctx = bootstrap.WithScheduledRefresh(ctx, p.recheck)
	started := time.Now()
	ctx, committed := evidence.TrackCollection(ctx, p.Module)
	doc, err := p.native(ctx, false)
	id := committed()
	switch {
	case errors.Is(err, operator.ErrDenied):
		return "scope_changed", id
	case failure.Primary(err) == failure.CodeBusy:
		return "busy", id
	case err != nil || doc["status"] != "ok":
		return "failed", id
	case id == "":
		return "unpublished", ""
	case !p.fresh(ctx, id, started):
		return "incomplete", id
	default:
		return "collected", id
	}
}

type sampleTick func(context.Context) (state, id string)

// Anchor all slots to the start. Time spent collecting never extends the
// window. A delayed wakeup must not replay missed work in a burst.
func (r *sampleReceipt) drive(ctx context.Context, tick sampleTick, save func() error) error {
	base := time.Now()
	r.Started = base.UTC()
	r.Deadline = r.Started.Add(sampleInterval * sampleRounds)
	r.State = "running"
	r.Slots = []sampleSlot{}
	seen := map[string]bool{}
	outcome := "completed"
	for i := range sampleRounds + 1 {
		if err := save(); err != nil {
			return err
		}
		at := base.Add(time.Duration(i) * sampleInterval)
		select {
		case <-ctx.Done():
			r.State = "cancelled"
			return errors.Join(ctx.Err(), save())
		case <-time.After(time.Until(at)):
		}
		if i == sampleRounds {
			break
		}
		slot := sampleSlot{Scheduled: at.UTC(), State: "missed"}
		if time.Since(at) < time.Minute && ctx.Err() == nil {
			round, cancel := context.WithDeadline(ctx, at.Add(sampleInterval))
			slot.State, slot.Collection = tick(round)
			if errors.Is(round.Err(), context.DeadlineExceeded) {
				slot.State = "timeout"
			}
			cancel()
			if slot.Collection != "" {
				if seen[slot.Collection] {
					slot.State = "reused"
				}
				seen[slot.Collection] = true
			}
		}
		if ctx.Err() != nil {
			slot.State = "cancelled"
			r.Slots = append(r.Slots, slot)
			r.State = "cancelled"
			return errors.Join(ctx.Err(), save())
		}
		r.Slots = append(r.Slots, slot)
		if slot.State == "scope_changed" {
			outcome = "scope_changed"
			break
		}
		if slot.State != "collected" {
			outcome = "incomplete"
		}
	}
	r.State = outcome
	if ctx.Err() != nil && outcome != "scope_changed" {
		r.State = "cancelled"
	}
	return errors.Join(ctx.Err(), save())
}

func (p samplePlan) run(ctx context.Context, announce func(string)) (sampleReceipt, error) {
	var r sampleReceipt
	if err := disk.PrepareDir(p.dir); err != nil {
		return r, err
	}
	lock, err := disk.TryLock(filepath.Join(p.dir, p.Module+".lock"))
	if err != nil {
		return r, err
	}
	if lock == nil {
		return r, failure.New(failure.CodeBusy, "sample").Because("sample_active")
	}
	defer lock.Close()
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return r, err
	}
	r = sampleReceipt{ID: hex.EncodeToString(nonce[:]), Environment: p.Environment, Module: p.Module, Digest: p.Digest}
	path := filepath.Join(p.dir, r.ID+".json")
	save := func() error {
		body, e := json.Marshal(r)
		if e != nil {
			return e
		}
		_, e = disk.WriteFile(context.WithoutCancel(ctx), path, body)
		if e == nil && len(r.Slots) == 0 && r.State == "running" {
			announce(r.ID)
		}
		return e
	}
	err = r.drive(ctx, p.collect, save)
	return r, err
}

func sampleStatusOperation() operator.Operation {
	return operator.Operation{ID: "netops.schedule.sample.status", Route: []string{"netops", "schedule", "sample", "status"}, Usage: "netops schedule sample status --id ID", Effect: "read", Description: "离线读取工单限时采样的轮次状态和证据批次，不发起采集",
		InputSchema:  input{"type": "object", "additionalProperties": false, "properties": input{"environment": environmentInput(), "id": input{"type": "string", "pattern": sampleID.String()}}, "required": []string{"id"}},
		OutputSchema: taskSchema(operator.ResultSchemaFor[sampleReceipt]()), Invoke: func(ctx context.Context, args input) (input, error) {
			if operator.DeviceAuthorization(ctx) != nil {
				return nil, operator.ErrDenied
			}
			r, err := readSample(ctx, property(args, "environment"), property(args, "id"))
			if err != nil {
				return nil, fmt.Errorf("sample status: %w", err)
			}
			doc := newOutcome("schedule.sample.status").document()
			doc["result"] = r
			return doc, nil
		}}
}
