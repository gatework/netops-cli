package netops

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/describe"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/journal"
	leasefile "github.com/gatework/netops/v2/store/lease"
	"github.com/gatework/netops/v2/term"
)

func (r Runtime) runChange(c *cobra.Command, o options, action changeAction) (resultErr error) {
	ref, verify := cmp.Or(action.apply, action.verify), action.verify != ""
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
		defer closeAttempt(j, &resultErr)
		ref = j.Plan
	}
	p, err := loadPlan(ctx, root, ref)
	if err != nil {
		return err
	}
	if err = p.checkConnection(ctx, r.env(), s); err != nil {
		return err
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
	if !r.env().Managed() && s.Inventory == "" {
		s.Inventory = p.Inventory
	}
	credentials := r.commandCredentials(ctx, s, path, o)
	s.Netdisco.CacheMode = string(inventory.CacheOnly)
	inv, err := r.readInventory(ctx, s, credentials, changeTargets)
	if err != nil {
		return err
	}
	if err := p.checkInventory(ctx, inv); err != nil {
		return err
	}
	var key *saveReservation
	if len(action.keys) > 0 {
		key, err = r.reserveSaveKey(ctx, p, inv, root, ref, action.keys[0])
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, key.lock.Close()) }()
		if key.binding.Attempt != "" {
			return key.replay(c, root)
		}
	}
	d, err := r.changeDialer(s, p, credentials)
	if err != nil {
		return err
	}
	if verify {
		return r.verifyChange(c, p, j, summary, root, d)
	}
	return r.applyChange(c, p, root, ref, d, key)
}

func (r Runtime) changeDialer(s settings, p reviewedPlan, credentials credentialLoader) (ops.Dialer, error) {
	if r.Dialer != nil {
		return r.Dialer, nil
	}
	env, err := credentials()
	if err != nil {
		return nil, err
	}
	s.Timeout = p.Timeout
	return r.dialer(s, env, true)
}

func (p reviewedPlan) checkConnection(ctx context.Context, e bootstrap.Env, s settings) error {
	if p.Environment != s.Environment {
		return bootstrap.FieldError("environment")
	}
	if e.Managed() {
		current, err := s.planConnection(ctx, e)
		if err != nil {
			return err
		}
		if p.Schema == 2 && p.Inventory == current.Inventory && p.SSH == current.SSH && p.HostKeys == current.HostKeys {
			return nil
		}
	} else if p.Schema == 1 && p.SSH == s.SSH {
		return nil
	}
	return fmt.Errorf("%w: 清单或连接设置与审阅计划不同", bootstrap.ErrConfig)
}

func (p reviewedPlan) checkInventory(ctx context.Context, inv *device.Inventory) error {
	authorize := p.authorize(ctx)
	for _, dev := range p.devices() {
		if err := authorize(dev); err != nil {
			return err
		}
		cur, ok := inv.Lookup(dev.ID)
		if !ok || !matchesDevice(dev, cur) {
			return fmt.Errorf("%w: 已审设备身份变更 %s", bootstrap.ErrConfig, term.SingleLine(dev.ID))
		}
	}
	return nil
}

func closeAttempt(j *journal.Attempt, result *error) {
	if err := j.Close(); err != nil {
		*result = errors.Join(*result, err)
	}
}

// authorize binds each callback to a reviewed participant and the live scope.
func (p reviewedPlan) authorize(ctx context.Context) func(device.Device) error {
	targets := make(map[string]device.Device, len(p.Targets))
	for _, d := range p.devices() {
		targets[d.ID] = d
	}
	allow := operator.DeviceAuthorization(ctx)
	return func(d device.Device) error {
		expected, ok := targets[d.ID]
		if !ok || !matchesDevice(expected, d) || allow != nil && !allow("netops", d) {
			return operator.ErrDenied
		}
		return ctx.Err()
	}
}

func (p reviewedPlan) validateBaselines() error {
	if p.Kind == "save" && (!p.Save || p.Backup || len(p.Scripts) > 0) {
		return bootstrap.ErrConfig
	}
	if p.Save {
		if err := p.validateSave(); err != nil {
			return err
		}
	} else if p.SavePolicy != 0 || len(p.SaveProcedures) != 0 {
		return bootstrap.ErrConfig
	}
	if p.Kind != "deploy" && p.Kind != "save" {
		return nil
	}
	for _, dev := range p.devices() {
		if !p.Baselines[dev.ID].Valid() {
			return fmt.Errorf("%w: 脚本执行需要带有全部目标配置基线的 --snapshot 计划", bootstrap.ErrConfig)
		}
	}
	return nil
}

func (p reviewedPlan) validateSave() error {
	ds := p.devices()
	if p.SavePolicy != savePolicyVersion || (p.Kind != "save" && p.Kind != "deploy") || !evidence.Digest(p.Snapshot).Valid() || len(p.SaveProcedures) != len(ds) {
		return bootstrap.ErrConfig
	}
	registry := vendors.Builtin()
	for _, dev := range ds {
		drv, err := registry.Lookup(dev.Platform)
		if err != nil {
			return err
		}
		digest, err := connector.SaveDigest(drv)
		if err != nil {
			return err
		}
		if digest != p.SaveProcedures[dev.ID] {
			return fmt.Errorf("%w: 保存规程已变更，请重新规划", bootstrap.ErrConfig)
		}
	}
	return nil
}

func startChangeAttempt(ctx context.Context, root, ref string, key *saveReservation) (*journal.Attempt, error) {
	j, err := journal.StartAttempt(ctx, root, ref)
	if err != nil || key == nil {
		return j, err
	}
	if err := key.bind(ctx, j.ID); err != nil {
		return nil, errors.Join(err, j.Close())
	}
	return j, nil
}

func (r Runtime) applyChange(c *cobra.Command, p reviewedPlan, root, ref string, d ops.Dialer, key *saveReservation) (resultErr error) {
	ctx := c.Context()
	if err := p.validateBaselines(); err != nil {
		return err
	}
	locks, err := leasefile.Open(r.env().SharedDir(bootstrap.LeaseArea))
	if err != nil {
		return err
	}
	manager := lease.NewManager(locks, nil)
	j, err := startChangeAttempt(ctx, root, ref, key)
	if err != nil {
		return err
	}
	defer closeAttempt(j, &resultErr)
	if err := environment.IndexChange(ctx, r.env().DatabaseTarget(p.Environment), p.Environment, "netops", ref, j.ID, "started"); err != nil {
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
	directory := batchStore.Root()
	if e := r.env(); e.Managed() {
		directory, err = filepath.Rel(e.Paths(p.Environment).Dir, directory)
		if err != nil || !filepath.IsLocal(directory) {
			return bootstrap.ErrConfig
		}
		directory = filepath.ToSlash(directory)
	}
	a := attemptSummary{ID: j.ID, Plan: ref, State: "started", Operation: "change.apply", Targets: slices.Clone(p.Targets), Directory: directory}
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
	if ctx.Err() != nil && r.delivery.WasSent() {
		a.State, a.Success, code = "uncertain", false, term.ExitUndecided
	}
	persistErr := r.persistApply(ctx, p.Environment, st, batchStore, &a)
	if persistErr != nil {
		a.State, a.Success = "incomplete", false
	}
	printErr := printAttempt(c, "apply", a)
	if (persistErr != nil || printErr != nil) && r.delivery.WasSent() {
		code = term.ExitUndecided
	}
	if code != term.ExitOK {
		err = errors.Join(err, &exitError{code})
	}
	return errors.Join(err, persistErr, printErr, ctx.Err())
}

// Finish the receipt under a bounded cleanup context even after cancellation.
// A failed publication must not leave a successful attempt in local readback.
func (r Runtime) persistApply(ctx context.Context, name string, st, batchStore *store.Store, a *attemptSummary) error {
	pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	_, reportErr := batchStore.WriteJSON(pc, "report.json", term.Document{Schema: "netops.change.apply.v1", Generated: r.Now().UTC(), Result: a.runResult})
	if reportErr != nil {
		a.State, a.Success = "incomplete", false
	}
	if _, err := st.WriteJSON(pc, "result.json", a); err != nil {
		return errors.Join(reportErr, err)
	}
	if err := environment.IndexChange(pc, r.env().DatabaseTarget(name), name, "netops", a.Plan, a.ID, a.State); err != nil {
		a.State, a.Success = "incomplete", false
		_, markErr := st.WriteJSON(pc, "result.json", a)
		return errors.Join(reportErr, err, markErr)
	}
	return reportErr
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
		if p.Kind == "save" {
			return "running_verified", nil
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
	if p.Kind == "save" && result.Success {
		result.State = "running_verified"
	}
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
	record, err := j.Record(ctx, j.Plan, dev.ID)
	if err != nil || record.Status != apply.StatusVerified || record.Unconfirmed || record.Mode != apply.ModeExecute || !matchesDevice(record.Identity.Device, dev) || record.Identity.PlanDigest != evidence.Digest(j.Plan) || record.Identity.Baseline != p.Baselines[dev.ID] || record.Observed != rec.Observed || record.Acked != rec.Accepted {
		return nil, errors.New("脚本执行日志不完整")
	}
	if rec.Plan != j.Plan || rec.Attempt != j.ID || !matchesDevice(rec.Device, dev) || !rec.Observed.Valid() || rec.Accepted != len(scriptsFor(p.Scripts, dev.Platform)) || rec.Pending != nil || rec.Saved != p.Save || rec.Code != "" {
		return nil, errors.New("脚本执行回执不完整")
	}
	if p.Kind == "save" {
		if len(record.Steps) != 1 || record.Steps[0].Stage != apply.StageSave || !record.Steps[0].Acked || record.Steps[0].Name != string(p.SaveProcedures[dev.ID]) || rec.Persistence == nil || !rec.Persistence.Sent || !rec.Persistence.Confirmed || rec.Persistence.Uncertain || rec.Observed != p.Baselines[dev.ID] {
			return nil, change.ErrUnverified
		}
	}
	if p.Backup {
		body, _, identity, err := readArtifact(ctx, st.Root(), dev.ID)
		if err != nil || !matchesDevice(identity, dev) || evidence.DigestOf(body) != rec.Observed {
			return nil, errBackupArtifact
		}
	}
	return func(ctx context.Context, s ops.Session) error {
		body, err := scriptConfig(ctx, s, dev)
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
		plan, err := decodeTopologyPlan(ob)
		if err != nil {
			return nil, err
		}
		intent := plan.Change()
		if intent == nil || !matchesDevice(plan.Target(), dev) {
			return nil, change.ErrInvalid
		}
		return func(ctx context.Context, s ops.Session) error {
			m, err := readTopology(ctx, s, dev.Platform)
			if err != nil {
				return err
			}
			if describe.NeighborFingerprint(m.Neighbors) != describe.NeighborFingerprint(ob.Neighbors) || !intent.Satisfied(m) {
				return change.ErrUnverified
			}
			if rec.Status == apply.StatusVerified && describe.Fingerprint(m) != rec.Observed {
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
