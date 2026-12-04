package netops

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lease"
	"github.com/gatework/netops/operator"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/journal"
)

type scriptResult struct {
	Device   device.Device       `json:"device"`
	Plan     string              `json:"plan"`
	Attempt  string              `json:"attempt"`
	Accepted int                 `json:"accepted"`
	Pending  *int                `json:"pending,omitempty"`
	Saved    bool                `json:"saved"`
	Observed evidence.Digest     `json:"configuration_sha256,omitempty"`
	Code     failure.Code        `json:"code,omitempty"`
	Backup   *backup.FileReceipt `json:"backup,omitempty"`
}

func scriptPath(d device.Device) string { return "scripts/" + store.Name(d.ID) + ".json" }

func scriptConfig(ctx context.Context, s ops.Session) (string, error) {
	cfg, ok := s.(ops.ConfigReader)
	if !ok {
		return "", failure.New(failure.CodeUnsupported, "deploy: configuration readback")
	}
	body, err := cfg.Config(ctx)
	if err == nil && body == "" {
		err = failure.New(failure.CodeIncomplete, "deploy: empty configuration")
	}
	return body, err
}

func (r Runtime) deploy(ctx context.Context, p reviewedPlan, d ops.Dialer, j *journal.Attempt, locks *lease.Manager, st *store.Store, result *runResult) error {
	ds := p.devices()
	if p.Backup {
		if err := backup.Begin(ctx, st, ds); err != nil {
			return err
		}
	}
	var failed atomic.Int64
	rep, err := batch.Run(ctx, ds, batch.Options[scriptResult]{Workers: p.Parallel, Timeout: p.Timeout, Events: batchEvents[scriptResult](r), Task: func(ctx context.Context, dev device.Device) (v scriptResult, err error) {
		v = scriptResult{Device: dev, Plan: j.Plan, Attempt: j.ID}
		if p.StopAfter > 0 && failed.Load() >= int64(p.StopAfter) {
			return v, batch.ErrSkipped
		}
		defer func() {
			v.Code = failure.Primary(err)
			pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
			defer cancel()
			_, saveErr := st.WriteJSON(pc, scriptPath(dev), v)
			err = errors.Join(err, saveErr)
			if err != nil {
				failed.Add(1)
			}
		}()
		err = r.deployDevice(ctx, dev, p, d, j, locks, st, &v)
		return v, err
	}})
	result.Batch = rep.Summary()
	result.Success = !rep.Failed() && err == nil
	pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	for _, item := range rep.Results {
		v := item.Value
		if v.Device.ID != "" {
			result.Scripts = append(result.Scripts, v)
		}
		status, reason := string(item.State), string(failure.Primary(item.Err))
		if item.State == batch.StateSkipped {
			reason = "not_started"
		} else if item.Err != nil && (v.Pending != nil || v.Accepted > 0) {
			status = "uncertain"
		}
		updateTarget(result, item.Device.ID, status, reason)
		if p.Backup {
			row := backup.FileReceipt{Selection: backup.Target(item.Device), Status: "failed", Source: cache.SourceUnavailable, Code: reason}
			if v.Backup != nil && v.Backup.Durable {
				row = *v.Backup
				result.Artifacts = append(result.Artifacts, backupArtifact(row))
			}
			result.Backups = append(result.Backups, row)
		}
	}
	if p.Backup {
		err = errors.Join(err, backup.Finish(pc, st, result.Backups))
	}
	return err
}

func (r Runtime) deployDevice(ctx context.Context, dev device.Device, p reviewedPlan, d ops.Dialer, j *journal.Attempt, locks *lease.Manager, st *store.Store, v *scriptResult) (err error) {
	set, err := locks.Acquire(ctx, []string{lease.Key(dev)}, lease.Holder{Tool: "netops", Actor: operator.ManagedActor(ctx), Purpose: j.ID}, p.Timeout+apply.DefaultPersistTimeout)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, locks.Release(ctx, set)) }()
	op, closeErr := d.Open(ctx, dev, func(ctx context.Context, s ops.Session) error {
		if expected, ok := p.Baselines[dev.ID]; ok {
			body, err := scriptConfig(ctx, s)
			if err != nil {
				return err
			}
			if expected != evidence.DigestString(body) {
				return errors.New("netops: device configuration differs from reviewed baseline")
			}
		} else if operator.ManagedActor(ctx) != "" {
			return errors.New("netops: missing managed configuration baseline")
		}
		return v.send(ctx, s, p, st, r)
	})
	return errors.Join(op, closeErr)
}

func (v *scriptResult) send(ctx context.Context, s ops.Session, p reviewedPlan, st *store.Store, r Runtime) error {
	for i, line := range scriptsFor(p.Scripts, v.Device.Platform) {
		v.Pending = &i
		if _, e := st.WriteJSON(ctx, scriptPath(v.Device), v); e != nil {
			v.Pending = nil
			return e
		}
		if e := s.Write(ctx, change.Command{Text: line, Sensitive: true}); e != nil {
			if failure.Primary(e) == failure.CodeRejected {
				v.Pending = nil
			}
			return e
		}
		v.Pending = nil
		v.Accepted++
		if _, e := st.WriteJSON(ctx, scriptPath(v.Device), v); e != nil {
			return e
		}
	}
	if p.Save {
		if e := s.Save(ctx); e != nil {
			return e
		}
		v.Saved = true
	}
	body, e := scriptConfig(ctx, s)
	if e != nil {
		return e
	}
	v.Observed = evidence.DigestString(body)
	if p.Backup {
		pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer cancel()
		rec, e := backup.Save(pc, st, v.Device, []byte(body), r.Now(), cache.SourceCollected)
		v.Backup = &rec
		return e
	}
	return nil
}
