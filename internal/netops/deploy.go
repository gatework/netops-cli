package netops

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/journal"
)

type scriptResult struct {
	Device      device.Device       `json:"device"`
	Plan        string              `json:"plan"`
	Attempt     string              `json:"attempt"`
	Accepted    int                 `json:"accepted"`
	Pending     *int                `json:"pending,omitempty"`
	Persistence *ops.SaveReceipt    `json:"persistence,omitempty"`
	Saved       bool                `json:"saved"`
	Observed    evidence.Digest     `json:"configuration_sha256,omitempty"`
	Code        failure.Code        `json:"code,omitempty"`
	Backup      *backup.FileReceipt `json:"backup,omitempty"`
}

func scriptPath(d device.Device) string { return "scripts/" + store.Name(d.ID) + ".json" }

func scriptConfig(ctx context.Context, s ops.Session, dev device.Device) (string, error) {
	body, raw, err := ops.CaptureConfig(ctx, s)
	if _, err = ops.BindCapture(dev, raw, err); err != nil {
		return "", err
	}
	return body, nil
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
		if v.Pending != nil || v.Accepted > 0 || v.Persistence != nil || v.Saved {
			r.delivery.Sent(j.ID)
		}
		if v.Device.ID != "" {
			result.Scripts = append(result.Scripts, v)
		}
		status, reason := string(item.State), string(failure.Primary(item.Err))
		if item.State == batch.StateSkipped {
			reason = "not_started"
		} else if item.Err != nil && (v.Pending != nil || v.Accepted > 0 || v.Persistence != nil) {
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
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer cancel()
		err = errors.Join(err, locks.Release(cleanup, set))
	}()
	plan := reviewedScript{dev: dev, baseline: p.Baselines[dev.ID], digest: evidence.Digest(j.Plan), commands: scriptCommands(p, dev)}
	// apply treats a procedure on the plan as a save-only operation.
	if p.Kind == "save" {
		plan.procedure = p.SaveProcedures[dev.ID]
	}
	a, err := apply.Begin(ctx, apply.Request[string]{Plan: plan, Journal: j.Execution(j.Plan, dev.ID), Mode: apply.ModeExecute, Now: r.Now, Reauthorize: p.authorize(ctx)})
	if err != nil {
		return err
	}
	stage := apply.StageOpen
	op, closeErr := d.Open(ctx, dev, func(ctx context.Context, s ops.Session) error {
		stage = apply.StagePrecheck
		sess := &scriptSession{Session: s, dev: dev, save: p.Save, approved: p.SaveProcedures[dev.ID], result: v}
		if _, err := a.Execute(ctx, sess); err != nil {
			return err
		}
		if p.Save && p.Kind != "save" {
			stage = apply.StageSave
			if err := a.SaveWithReceipt(ctx, func(ctx context.Context) (ops.SaveReceipt, error) {
				return sess.SaveReviewedWithReceipt(ctx, sess.approved)
			}); err != nil {
				return err
			}
			v.Saved = true
		}
		if p.Backup {
			stage = apply.StageJournal
			pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
			defer cancel()
			receipt, err := backup.Save(pc, st, dev, []byte(sess.body), r.Now(), cache.SourceCollected)
			v.Backup = &receipt
			return err
		}
		return nil
	})
	rec, err := a.Finalize(ctx, stage, op, closeErr)
	v.Accepted, v.Pending, v.Observed = rec.Acked, rec.Pending, rec.Observed
	return err
}

// reviewedScript executes an opaque, digest-bound command list. Verification
// records the observed running configuration for subsequent exact comparison.
type reviewedScript struct {
	procedure        evidence.Digest
	dev              device.Device
	baseline, digest evidence.Digest
	commands         []change.Command
}

func (p reviewedScript) SaveProcedure() evidence.Digest   { return p.procedure }
func (p reviewedScript) Meta() change.Meta                { return change.Meta{ID: string(p.digest)} }
func (p reviewedScript) Target() device.Device            { return p.dev.Clone() }
func (p reviewedScript) Baseline() evidence.Digest        { return p.baseline }
func (p reviewedScript) Digest() (evidence.Digest, error) { return p.digest, nil }
func (p reviewedScript) Commands() []change.Command       { return p.commands }
func (p reviewedScript) Precheck(before string) (change.Readiness, error) {
	if evidence.DigestString(before) != p.baseline {
		return 0, change.ErrDrifted
	}
	return change.Ready, nil
}
func (p reviewedScript) Verify(_, after string) (evidence.Digest, error) {
	if after == "" {
		return "", change.ErrUnverified
	}
	return evidence.DigestString(after), nil
}

func scriptCommands(p reviewedPlan, dev device.Device) []change.Command {
	commands := change.Commands(scriptsFor(p.Scripts, dev.Platform)...)
	for i := range commands {
		commands[i].Sensitive = true
	}
	return commands
}

type scriptSession struct {
	ops.Session
	dev      device.Device
	save     bool
	approved evidence.Digest
	result   *scriptResult
	writer   ops.Writer
	body     string
}

func (s *scriptSession) SaveReviewedWithReceipt(ctx context.Context, digest evidence.Digest) (ops.SaveReceipt, error) {
	saver, ok := s.Session.(ops.ReviewedSaver)
	if !ok {
		return ops.SaveReceipt{}, failure.New(failure.CodeUnsupported, "reviewed save")
	}
	// apply has already durably recorded this step's intent.
	receipt, err := ops.ConfirmSave(ctx, saver, digest)
	s.result.Persistence = &receipt
	s.result.Saved = err == nil
	return receipt, err
}

func (s *scriptSession) Read(ctx context.Context) (string, error) {
	text, err := scriptConfig(ctx, s.Session, s.dev)
	s.body = text
	return text, err
}
func (s *scriptSession) PrepareWrites(ctx context.Context, commands []change.Command) error {
	if pf, ok := s.Session.(ops.Preflighter); ok {
		if err := pf.Preflight(ctx, commands, "", s.save); err != nil {
			return err
		}
	}
	var ok bool
	if s.writer, ok = s.Session.(ops.Writer); !ok {
		return failure.New(failure.CodeUnsupported, "write")
	}
	if s.save {
		saver, ok := s.Session.(ops.ReviewedSaver)
		if !ok {
			return failure.New(failure.CodeUnsupported, "reviewed save")
		}
		return saver.CheckSave(ctx, s.approved)
	}
	return nil
}
func (s *scriptSession) Write(ctx context.Context, cmd change.Command) error {
	return s.writer.Write(ctx, cmd)
}
