package netops

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"

	"github.com/gatework/netops/store/environment"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/describe"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/lease"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"
	leasefile "github.com/gatework/netops/store/lease"
	"github.com/gatework/netops/term"
)

func (r Runtime) runChange(c *cobra.Command, o options, ref string, verify bool) error {
	ctx := c.Context()
	s, path, err := r.load(ctx, o)
	if err != nil {
		return err
	}
	r.profile, r.quiet = s.profile, o.quiet
	root := r.changeRoot(s)
	var j *journal.Attempt
	var summary attemptSummary
	if verify {
		j, summary, err = readAttempt(ctx, root, ref)
		if err != nil {
			return err
		}
		ref = j.Plan
	}
	p, err := loadPlan(ctx, root, ref)
	if err != nil {
		return err
	}
	if p.Environment != s.Environment || p.SSH != s.SSH {
		return fmt.Errorf("%w: 环境或设备连接设置与审阅计划不同", bootstrap.ErrConfig)
	}
	if verify {
		p, summary, err = p.scopedVerification(ctx, summary)
		if err != nil {
			return err
		}
		if summary.State == "incomplete" || summary.State == "started" {
			return errors.Join(printAttempt(c, "verify", summary), &exitError{term.ExitUndecided})
		}
	}
	if s.Inventory == "" {
		s.Inventory = p.Inventory
	}
	if s.profile != nil && !o.noSettings {
		o.envFile = cmp.Or(o.envFile, s.profile.EnvFile)
	}
	credentials := sync.OnceValues(func() (map[string]string, error) { return r.loadCredentials(ctx, path, o.envFile) })
	s.Netdisco.CacheMode = string(inventory.CacheOnly)
	inv, err := r.readInventory(ctx, s, credentials, false)
	if err != nil {
		return err
	}
	for _, dev := range p.devices() {
		cur, ok := inv.Lookup(dev.ID)
		if !ok || !matchesDevice(dev, cur) {
			return fmt.Errorf("%w: 已审设备身份变更 %s", bootstrap.ErrConfig, term.SingleLine(dev.ID))
		}
	}
	d := r.Dialer
	if d == nil {
		env, err := credentials()
		if err != nil {
			return err
		}
		s.Timeout = p.Timeout
		d, err = r.dialer(s, env, true)
		if err != nil {
			return err
		}
	}
	if verify {
		return r.verifyChange(c, p, j, summary, root, d)
	}
	return r.applyChange(c, p, root, ref, d)
}

func (r Runtime) applyChange(c *cobra.Command, p reviewedPlan, root, ref string, d ops.Dialer) error {
	ctx := c.Context()
	locks, err := leasefile.Open(r.env().SharedDir(bootstrap.LeaseArea))
	if err != nil {
		return err
	}
	manager := lease.NewManager(locks, nil)
	j, err := journal.StartAttempt(ctx, root, ref)
	if err != nil {
		return err
	}
	if err := environment.IndexChange(ctx, r.env().DataRoot(), p.Environment, "netops", ref, j.ID, "started"); err != nil {
		return err
	}
	st, err := store.OpenExisting(filepath.Join(root, "attempts", j.ID))
	if err != nil {
		return err
	}
	batchStore, err := store.Open(filepath.Join(st.Root(), "batch"))
	if err != nil {
		return err
	}
	a := attemptSummary{ID: j.ID, Plan: ref, State: "started", runResult: runResult{Operation: "change.apply", Targets: slices.Clone(p.Targets), Directory: batchStore.Root()}}
	if _, err = st.WriteJSON(ctx, "result.json", a); err != nil {
		return err
	}
	if !r.quiet {
		if err := term.Printf(r.Err, "执行 %s  计划 %s\n", j.ID, ref); err != nil {
			return err
		}
	}
	if p.Kind == "topology" {
		err = r.applyTopology(ctx, d, p, j, manager, &a.runResult)
	} else {
		err = r.deploy(ctx, p, d, j, manager, batchStore, &a.runResult)
	}
	if p.Policy == "strict" {
		for _, t := range a.Targets {
			if t.Status != "succeeded" && t.Status != "no_change" {
				a.Success = false
			}
		}
	}
	code := executionStatus(&a, err)
	pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	_, reportErr := batchStore.WriteJSON(pc, "report.json", term.Document{Schema: "netops.change.apply.v1", Generated: r.Now().UTC(), Result: a.runResult})
	if reportErr != nil {
		a.State, a.Success, code = "incomplete", false, term.ExitUndecided
	}
	_, persistErr := st.WriteJSON(pc, "result.json", a)
	if persistErr == nil {
		persistErr = environment.IndexChange(pc, r.env().DataRoot(), p.Environment, "netops", ref, j.ID, a.State)
	}
	if e := printAttempt(c, "apply", a); e != nil {
		return e
	}
	if err := errors.Join(persistErr, reportErr); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if code != 0 {
		return &exitError{code}
	}
	return err
}

// Verification reads the exact attempt's terminal, per-device records. It never
// opens a write session for a skipped device or upgrades an uncertain receipt.
func (r Runtime) verifyChange(c *cobra.Command, p reviewedPlan, j *journal.Attempt, a attemptSummary, root string, d ops.Dialer) error {
	ctx := c.Context()
	st, err := store.OpenExisting(filepath.Join(root, "attempts", j.ID, "batch"))
	if err != nil {
		return err
	}
	ds := p.devices()
	code := term.ExitOK
	if !a.Success {
		code = term.ExitError
	}
	state := make(map[string]string, len(a.Targets))
	for _, row := range a.Targets {
		state[row.Device.ID] = row.Status
	}
	result := a
	result.Operation = "change.verify"
	result.Targets = slices.Clone(p.Targets)
	rep, err := batch.Run(ctx, ds, batch.Options[string]{Workers: p.Parallel, Timeout: p.Timeout, Task: func(ctx context.Context, dev device.Device) (string, error) {
		if state[dev.ID] != "succeeded" {
			return cmp.Or(state[dev.ID], "not_started"), errors.New("执行回执未确认")
		}
		check, err := reviewedReadback(ctx, p, dev, j, st)
		if err != nil {
			if errors.Is(err, errBackupArtifact) {
				return "failed", err
			}
			return "uncertain", err
		}
		op, closeErr := d.Open(ctx, dev, check)
		if err := errors.Join(op, closeErr); err != nil {
			return "failed", err
		}
		return "verified", nil
	}})
	for _, row := range rep.Results {
		updateTarget(&result.runResult, row.Device.ID, cmp.Or(row.Value, "failed"), string(failure.Primary(row.Err)))
		if row.Value == "uncertain" {
			code = term.ExitUndecided
		} else if row.Err != nil && code == 0 {
			code = term.ExitError
		}
	}
	result.Batch = rep.Summary()
	result.Success = code == 0 && err == nil
	result.State = "verified"
	if !result.Success {
		result.State = "unverified"
	}
	rec := verificationReceipt{Attempt: j.ID, Plan: j.Plan, Checked: r.Now().UTC(), State: result.State, Targets: result.Targets}
	ledger, openErr := store.OpenExisting(filepath.Join(root, "attempts", j.ID))
	if openErr != nil {
		return openErr
	}
	pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	name := "verifications/" + rec.Checked.Format("20060102T150405.000000000Z") + "-" + rand.Text() + ".json"
	if _, saveErr := ledger.WriteJSON(pc, name, rec); saveErr != nil {
		return saveErr
	}
	result.Verification = &rec
	if e := printAttempt(c, "verify", result); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return &exitError{code}
	}
	return nil
}

func reviewedReadback(ctx context.Context, p reviewedPlan, dev device.Device, j *journal.Attempt, st *store.Store) (func(context.Context, ops.Session) error, error) {
	if p.Kind == "topology" {
		return topologyReadback(ctx, p, dev, j)
	}
	var rec scriptResult
	if err := st.ReadJSON(ctx, scriptPath(dev), 0, &rec); err != nil {
		return nil, err
	}
	if rec.Plan != j.Plan || rec.Attempt != j.ID || !matchesDevice(rec.Device, dev) || !rec.Observed.Valid() || rec.Accepted != len(scriptsFor(p.Scripts, dev.Platform)) || rec.Pending != nil || rec.Saved != p.Save || rec.Code != "" {
		return nil, errors.New("脚本执行回执不完整")
	}
	if p.Backup {
		body, _, identity, err := readArtifact(ctx, st.Root(), dev.ID)
		if err != nil || !matchesDevice(identity, dev) || evidence.DigestOf(body) != rec.Observed {
			return nil, errBackupArtifact
		}
	}
	return func(ctx context.Context, s ops.Session) error {
		body, err := scriptConfig(ctx, s)
		if err != nil {
			return err
		}
		if evidence.DigestString(body) != rec.Observed {
			return failure.New(failure.CodeDrifted, "verify: running configuration")
		}
		return nil
	}, nil
}

func topologyReadback(ctx context.Context, p reviewedPlan, dev device.Device, j *journal.Attempt) (func(context.Context, ops.Session) error, error) {
	rec, err := j.Record(ctx, dev.ID, dev.ID)
	if err != nil {
		return nil, err
	}
	for _, ob := range p.Topology {
		if ob.Device.ID != dev.ID || ob.Plan == nil {
			continue
		}
		if rec.Identity.PlanDigest != ob.Plan.Digest || !matchesDevice(rec.Identity.Device, dev) || !rec.Status.Success() || rec.Mode != apply.ModeExecute || rec.Unconfirmed {
			return nil, errors.New("拓扑执行回执不完整")
		}
		var intent describe.Change
		if err := json.Unmarshal(ob.Plan.Change, &intent); err != nil {
			return nil, err
		}
		return func(ctx context.Context, s ops.Session) error {
			m, err := readTopology(ctx, s, dev.Platform)
			if err != nil {
				return err
			}
			if topologyFingerprint(describe.Model{Neighbors: m.Neighbors}) != topologyFingerprint(describe.Model{Neighbors: ob.Neighbors}) || !intent.Satisfied(m) {
				return change.ErrUnverified
			}
			if rec.Status == apply.StatusVerified && topologyFingerprint(m) != rec.Observed {
				return failure.New(failure.CodeDrifted, "verify: topology")
			}
			return nil
		}, nil
	}
	return nil, errors.New("执行目标缺少拓扑计划")
}

func executionStatus(a *attemptSummary, err error) int {
	code := term.ExitOK
	a.State = "completed"
	if err != nil || !a.Success {
		a.Success, a.State, code = false, "failed", term.ExitError
	}
	for _, t := range a.Targets {
		if t.Status == "uncertain" {
			a.State, code = "uncertain", term.ExitUndecided
		}
	}
	return code
}
