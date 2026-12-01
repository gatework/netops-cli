package netops

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/netops/term"
)

// backupDialer augments the port, leaving backup parsing, versioning and batch
// accounting to ops.Backup. Exact current bytes survive a later Close failure.
type backupDialer struct {
	ops.Dialer
	save      bool
	st        *store.Store
	now       func() time.Time
	mu        sync.Mutex
	artifacts []artifact
	progress  *backupProgress
}
type backupSession struct {
	ops.Session
	cfg  ops.ConfigReader
	text string
}

func (s *backupSession) Config(ctx context.Context) (string, error) {
	text, err := s.cfg.Config(ctx)
	if err == nil && text == "" {
		return "", failure.New(failure.CodeIncomplete, "backup: empty configuration")
	}
	if err == nil {
		s.text = text
	}
	return text, err
}
func (d *backupDialer) Open(ctx context.Context, dev device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	var wrapped *backupSession
	op, closeErr := d.Dialer.Open(ctx, dev, func(ctx context.Context, s ops.Session) error {
		if d.save {
			d.progress.stage(dev, backupSave, time.Now())
			if err := s.Save(ctx); err != nil {
				return err
			}
		}
		cfg, ok := s.(ops.ConfigReader)
		if !ok {
			return failure.New(failure.CodeUnsupported, "backup: config reader")
		}
		d.progress.stage(dev, backupCollect, time.Now())
		wrapped = &backupSession{Session: s, cfg: cfg}
		return fn(ctx, wrapped)
	})
	if wrapped != nil && wrapped.text != "" {
		d.progress.stage(dev, backupStore, time.Now())
		pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		rel := filename(dev, ".txt")
		receipt, err := d.st.Write(pc, rel, []byte(wrapped.text))
		d.mu.Lock()
		d.artifacts = append(d.artifacts, artifact{Device: dev.ID, Path: rel, Bytes: len(wrapped.text), SHA256: string(evidence.DigestString(wrapped.text)), Durable: receipt.Durable, Kind: "text", ObservedAt: d.now().UTC()})
		d.mu.Unlock()
		op = errors.Join(op, err)
	}
	return op, closeErr
}
func dialect(d device.Device) config.Dialect {
	switch d.Platform {
	case "h3c", "h3c_wireless", "huawei":
		return config.Comware()
	case "cisco_ios", "cisco_nxos", "centec", "hillstone":
		return config.Cisco()
	default:
		return config.Dialect{Name: d.Platform}
	}
}
func (r Runtime) backup(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, st *store.Store, result *runResult) error {
	dir, err := r.collectionPath("configs", "archive")
	if err != nil {
		return err
	}
	ar, err := archive.Open(dir)
	if err != nil {
		return err
	}
	if err := backup.Begin(ctx, st, ds); err != nil {
		return err
	}
	outcomes := make(map[string]backup.FileReceipt, len(ds))
	live, err := r.reuseConfigurations(ctx, ds, s.Directory, o.maxAge, st, result, outcomes)
	if err != nil {
		return err
	}
	if reused := len(ds) - len(live); reused > 0 {
		r.emit("有效期内复用配置备份 %d 台\n", reused)
	}
	display := r.backupDisplay(ctx, len(live), len(result.Targets)-len(ds), s.Parallel, o.details || o.save)
	adapted := &backupDialer{Dialer: d, save: o.save, st: st, progress: display.stages, now: r.Now}
	rep, err := ops.Backup(ctx, ops.BackupRequest{Devices: live, Dialer: adapted, Archive: ar, Workers: s.Parallel, Timeout: s.Timeout, Events: display.events, Dialect: dialect, Command: configReadCommand, Now: r.Now})
	if display.close != nil {
		err = errors.Join(err, display.close(rep.Results))
	}
	result.Batch = rep.Summary()
	result.Artifacts = append(result.Artifacts, adapted.artifacts...)
	artifacts := map[string]artifact{}
	for _, a := range adapted.artifacts {
		artifacts[a.Device] = a
	}
	result.Success = !rep.Failed() && err == nil
	for _, x := range rep.Results {
		code := string(failure.Primary(x.Err))
		if x.State == batch.StateSkipped && ctx.Err() != nil {
			code = string(failure.CodeCancelled)
		}
		updateTarget(result, x.Device.ID, string(x.State), code)
		row := backup.FileReceipt{Selection: backup.Target(x.Device), Status: "failed", Code: code, Source: cache.SourceUnavailable}
		if x.State == batch.StateSucceeded {
			a := artifacts[x.Device.ID]
			row.Status, row.Source, row.Format, row.Path, row.Bytes, row.Digest, row.Finished = "backed_up", cache.SourceCollected, "text", a.Path, a.Bytes, evidence.Digest(a.SHA256), a.ObservedAt
		}
		outcomes[x.Device.ID] = row
	}
	valid := 0
	for _, dev := range ds {
		row := outcomes[dev.ID]
		if row.Status == "backed_up" {
			valid++
		}
		result.Backups = append(result.Backups, row)
	}
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if e := backup.Finish(persist, st, result.Backups); e != nil {
		return errors.Join(err, e)
	}
	if valid > 0 && ctx.Err() == nil {
		err = errors.Join(err, store.PublishBatchLink(ctx, r.latest(), "backup", st.Root()))
	}
	return err
}
func configReadCommand(dev device.Device) string {
	drv, err := vendors.Builtin().Lookup(dev.Platform)
	if err != nil {
		return ""
	}
	reader, ok := driver.As[driver.ConfigReader](drv)
	if !ok {
		return ""
	}
	steps := reader.ConfigSteps()
	if len(steps) == 0 {
		return ""
	}
	return steps[0].Text
}

func (r Runtime) reuseConfigurations(ctx context.Context, ds []device.Device, runs string, maxAge time.Duration, st *store.Store, result *runResult, receipts map[string]backup.FileReceipt) ([]device.Device, error) {
	if maxAge == 0 {
		return ds, nil
	}
	prior, err := openBackupAttempt(ctx, runs, r.latest())
	if errors.Is(err, fs.ErrNotExist) {
		return ds, nil
	}
	if err != nil {
		return nil, err
	}
	var live []device.Device
	for _, dev := range ds {
		body, at, ok, err := prior.Reuse(ctx, dev, r.Now(), maxAge)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !ok || err != nil {
			live = append(live, dev)
			continue
		}
		rec, err := backup.Save(ctx, st, dev, []byte(body), at, cache.SourceReused)
		if err != nil {
			return nil, err
		}
		result.Artifacts = append(result.Artifacts, artifact{Device: dev.ID, Path: rec.Path, Bytes: rec.Bytes, SHA256: string(rec.Digest), Durable: true, Kind: "text", ObservedAt: at})
		receipts[dev.ID] = rec
		updateTarget(result, dev.ID, "succeeded", "")
	}
	return live, nil
}

func (r Runtime) collect(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, commands []string, st *store.Store, result *runResult) error {
	if len(commands) == 0 {
		return errUsage
	}
	dir, err := r.collectionPath("runtime", "snapshots")
	if err != nil {
		return err
	}
	snap, err := snapshot.Open(dir)
	if err != nil {
		return err
	}
	policy := cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour}
	if o.maxAge > 0 {
		policy.Mode, policy.DefaultTTL = cache.ModeAuto, o.maxAge
	}
	req := ops.RefreshRequest{Devices: ds, Dimensions: []evidence.Dimension{"commands"}, Probes: ops.CommandSet{"commands": commands}, Dialer: d, Snapshots: snap, Workers: s.Parallel, Timeout: s.Timeout, Policy: policy, Now: r.Now}
	data, err := r.collectRuntime(ctx, req, "采集设备回显")
	result.Batch, result.Receipts = data.Rounds, data.Receipts
	result.Success = err == nil && len(data.Receipts) == len(ds)
	for _, receipt := range data.Receipts {
		status := batch.StateSucceeded
		code := receiptFailure(receipt)
		if code != "" {
			status = batch.StateFailed
			result.Success = false
		}
		updateTarget(result, receipt.Device.ID, string(status), string(code))
	}
	if ctx.Err() != nil {
		for _, round := range data.Rounds {
			for _, row := range round.Devices {
				if row.State == batch.StateSkipped {
					updateTarget(result, row.Device.ID, string(row.State), string(failure.CodeCancelled))
				}
			}
		}
	}
	byHost := make(map[netip.Addr]device.Device, len(ds))
	for _, dev := range ds {
		byHost[dev.Mgmt] = dev
	}
	for _, c := range data.Captures {
		if ctx.Err() != nil {
			// The shared snapshot already holds completed device evidence.
			break
		}
		dev := byHost[c.Host]
		a, saveErr := writeRuntimeArtifact(ctx, st, dev, c)
		result.Artifacts = append(result.Artifacts, a)
		if saveErr != nil && ctx.Err() == nil {
			err = errors.Join(err, saveErr)
			result.Success = false
			updateTarget(result, dev.ID, "failed", "storage_failed")
		}
	}
	if len(data.Captures) > 0 && err == nil && ctx.Err() == nil {
		err = store.PublishBatchLink(ctx, r.latest(), "commands", st.Root())
	}
	return err
}

func writeRuntimeArtifact(ctx context.Context, st *store.Store, dev device.Device, c capture.Capture) (artifact, error) {
	var body []byte
	for _, output := range c.Outputs {
		body = append(body, output.Raw...)
		body = append(body, '\n')
	}
	name := filename(dev, ".txt")
	rec, err := st.Write(ctx, name, body)
	if err == nil {
		err = snapshot.WriteDir(ctx, filepath.Join(st.Root(), dev.Mgmt.String()), c)
	}
	a := artifact{Device: dev.ID, Path: name, Bytes: len(body), SHA256: string(evidence.DigestOf(body)), Durable: rec.Durable, Kind: "text", ObservedAt: c.RecordedAt()}
	return a, err
}

func (r Runtime) collectRuntime(ctx context.Context, req ops.RefreshRequest, phase string) (ops.Refreshed, error) {
	if r.quiet {
		return ops.Refresh(ctx, req)
	}
	progress := term.NewBatchProgress(ctx, r.Err, r.Environ["TERM"] == "dumb")
	req.OnPlan = func(total int) { progress.Begin(phase, total) }
	req.Events.Started = func(d device.Device) { progress.Start(d.Mgmt) }
	req.Events.Finished = func(res batch.Result[capture.Capture]) {
		progress.Finish(res.Device.Mgmt, res.State == batch.StateSucceeded)
	}
	data, err := ops.Refresh(ctx, req)
	progress.Close()
	return data, errors.Join(err, progress.Err())
}

type scriptResult struct {
	Accepted int          `json:"accepted"`
	Saved    bool         `json:"saved"`
	Skipped  bool         `json:"skipped"`
	Code     failure.Code `json:"code,omitempty"`
}

func (r Runtime) deploy(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, scripts map[string][]string, st *store.Store, result *runResult) error {
	if o.stopAfter < 0 {
		return errUsage
	}
	var failed atomic.Int64
	var mu sync.Mutex
	rep, err := batch.Run(ctx, ds, batch.Options[scriptResult]{Workers: s.Parallel, Timeout: s.Timeout, Events: batchEvents[scriptResult](r), Task: func(ctx context.Context, dev device.Device) (v scriptResult, err error) {
		if o.stopAfter > 0 && failed.Load() >= int64(o.stopAfter) {
			v.Skipped = true
			return v, nil
		}
		cmds, ok := scripts[dev.Platform]
		if !ok {
			cmds = scripts[""]
		}
		if len(cmds) == 0 {
			v.Skipped = true
			return v, nil
		}
		op, ce := d.Open(ctx, dev, func(ctx context.Context, session ops.Session) error {
			return scriptSession(ctx, session, cmds, o, dev, st, &v, &mu, result)
		})
		err = errors.Join(op, ce)
		if err != nil {
			failed.Add(1)
			v.Code = failure.Primary(err)
		}
		return v, err
	}, Sink: func(ctx context.Context, res batch.Result[scriptResult]) error {
		_, e := st.WriteJSON(ctx, "scripts/"+store.Name(res.Device.ID)+".json", res.Value)
		return e
	}})
	result.Batch = rep.Summary()
	result.Success = !rep.Failed() && err == nil
	for _, x := range rep.Results {
		status := string(x.State)
		reason := string(failure.Primary(x.Err))
		if x.Value.Skipped {
			status = "skipped"
			reason = "not_admitted"
		}
		updateTarget(result, x.Device.ID, status, reason)
	}
	return err
}

func scriptSession(ctx context.Context, session ops.Session, cmds []string, o options, dev device.Device, st *store.Store, v *scriptResult, mu *sync.Mutex, result *runResult) error {
	for _, line := range cmds {
		if e := session.Write(ctx, change.Command{Text: line, Sensitive: true}); e != nil {
			return e
		}
		v.Accepted++
	}
	if o.save {
		if e := session.Save(ctx); e != nil {
			return e
		}
		v.Saved = true
	}
	if o.backup {
		cfg, ok := session.(ops.ConfigReader)
		if !ok {
			return failure.New(failure.CodeUnsupported, "deploy: backup")
		}
		text, e := cfg.Config(ctx)
		if e != nil {
			return e
		}
		rec, e := st.Write(ctx, filename(dev, ".txt"), []byte(text))
		mu.Lock()
		result.Artifacts = append(result.Artifacts, artifact{Device: dev.ID, Path: filename(dev, ".txt"), Bytes: len(text), SHA256: string(evidence.DigestString(text)), Durable: rec.Durable, Kind: "text"})
		mu.Unlock()
		return e
	}
	return nil
}
