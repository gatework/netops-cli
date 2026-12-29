package netops

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

// backupDialer augments the port, leaving backup parsing, versioning and batch
// accounting to ops.Backup. Exact current bytes survive a later Close failure.
type backupDialer struct {
	ops.Dialer

	shared *archive.Archive
	st     *store.Store

	mu       sync.Mutex
	receipts []backup.FileReceipt
	progress *backupProgress
}
type backupSession struct {
	ops.Session
	dev     device.Device
	read    archive.ReadResult
	managed bool
}

func (s *backupSession) ConfigCapture(ctx context.Context) (string, capture.Capture, error) {
	if s.managed {
		read, raw, err := collection.ReadVerifiedCapture(ctx, s.dev, s.Session)
		s.read = read
		return read.Text, raw, err
	}
	text, raw, err := ops.CaptureConfig(ctx, s.Session)
	raw, err = ops.BindCapture(s.dev, raw, err)
	if err != nil {
		return "", raw, err
	}
	s.read = archive.ReadResult{Text: text, ObservedAt: raw.RecordedAt()}
	return text, raw, nil
}
func (d *backupDialer) Open(ctx context.Context, dev device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	var wrapped *backupSession
	op, closeErr := d.Dialer.Open(ctx, dev, func(ctx context.Context, s ops.Session) error {
		_, ok := s.(ops.ConfigCapturer)
		if !ok {
			return failure.New(failure.CodeUnsupported, "backup: config reader")
		}
		d.progress.stage(dev, backupCollect, time.Now())
		wrapped = &backupSession{Session: s, dev: dev, managed: d.shared != nil}
		return fn(ctx, wrapped)
	})
	pc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var read archive.ReadResult
	if wrapped != nil {
		read = wrapped.read
	}
	read.CloseErr = closeErr
	if d.shared != nil {
		_, storeErr := d.shared.ObserveVerified(pc, dev, dev.Labels["view"], cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
			return read, op
		})
		op = errors.Join(op, storeErr)
	}
	if read.Text != "" {
		d.progress.stage(dev, backupStore, time.Now())
		receipt, err := backup.Save(pc, d.st, dev, []byte(read.Text), read.ObservedAt, cache.SourceCollected)
		receipt.SessionIdentity, receipt.CollectionID = read.Identity, read.CollectionID
		d.mu.Lock()
		d.receipts = append(d.receipts, receipt)
		d.mu.Unlock()
		op = errors.Join(op, err)
	}
	return op, closeErr
}
func dialect(d device.Device) config.Dialect {
	if v := profiles.VersionDialect(d.Platform); v.Name != "" {
		return v
	}
	return config.Dialect{Name: d.Platform}
}
func (r Runtime) backup(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, st *store.Store, result *runResult) error {
	started := r.Now()
	dir, err := r.collectionPath("configs")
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
	adapted := &backupDialer{Dialer: d, st: st}
	if s.profile != nil {
		adapted.shared, err = archive.Open(s.profile.Storage().Configurations)
		if err != nil {
			return err
		}
	}
	display := r.backupDisplay(ctx, len(live), len(result.Targets)-len(ds), s.Parallel, o.details)
	adapted.progress = display.stages
	rep, err := ops.Backup(ctx, ops.BackupRequest{Devices: live, Dialer: adapted, Archive: ar, Workers: s.Parallel, Timeout: s.Timeout, Events: display.events, Dialect: dialect, Now: r.Now})
	if display.close != nil {
		err = errors.Join(err, display.close(rep.Results))
	}
	result.Batch = rep.Summary()
	for _, receipt := range adapted.receipts {
		result.Artifacts = append(result.Artifacts, backupArtifact(receipt))
		outcomes[receipt.Identity.ID] = receipt
	}
	result.Success = !rep.Failed() && err == nil
	for _, x := range rep.Results {
		code := string(failure.Primary(x.Err))
		if x.State == batch.StateSkipped && ctx.Err() != nil {
			code = string(failure.CodeCancelled)
		}
		updateTarget(result, x.Device.ID, string(x.State), code)
		if x.State != batch.StateSucceeded {
			outcomes[x.Device.ID] = backup.FileReceipt{Selection: backup.Target(x.Device), Status: "failed", Code: code, Source: cache.SourceUnavailable}
		}

	}
	valid := 0
	for _, dev := range ds {
		row := outcomes[dev.ID]
		if row.Status == "backed_up" {
			valid++
		}
		result.Backups = append(result.Backups, row)
	}
	if e := r.publishBackups(ctx, st, s, started, result); e != nil {
		return errors.Join(err, e)
	}
	if valid > 0 && ctx.Err() == nil {
		err = errors.Join(err, store.PublishBatchLink(ctx, r.latest(), "backup", st.Root()))
	}
	return err
}
func backupArtifact(r backup.FileReceipt) artifact {
	return artifact{Device: r.Identity.ID, Path: r.Path, Bytes: r.Bytes, SHA256: string(r.Digest), Durable: r.Durable, Kind: r.Format, Purpose: configurationArtifact, ObservedAt: r.Finished}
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
		var body string
		var record backup.Record
		var ok bool
		if r.profile != nil && r.profile.Paths.Dir != "" {
			body, record, ok, err = prior.ReuseVerified(ctx, dev, r.Now(), maxAge)
		} else {
			body, record.CapturedAt, ok, err = prior.Reuse(ctx, dev, r.Now(), maxAge)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !ok || err != nil {
			live = append(live, dev)
			continue
		}
		rec, err := backup.Save(ctx, st, dev, []byte(body), record.CapturedAt, cache.SourceReused)
		rec.SessionIdentity, rec.CollectionID = record.SessionIdentity, record.CollectionID
		if err != nil {
			return nil, err
		}
		result.Artifacts = append(result.Artifacts, backupArtifact(rec))
		receipts[dev.ID] = rec
		updateTarget(result, dev.ID, "succeeded", "")
	}
	return live, nil
}

func (r Runtime) collect(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, commands []string, st *store.Store, result *runResult) error {
	if len(commands) == 0 {
		return errUsage
	}
	snap, err := r.runtimeStore(ds)
	if err != nil {
		return err
	}
	policy := s.acquisitionPolicy(o.maxAge)
	req := ops.RefreshRequest{Devices: ds, Dimensions: []evidence.Dimension{"commands"}, Probes: ops.CommandSet{"commands": commands}, Dialer: d, Snapshots: snap, RequireIdentity: true, Workers: s.Parallel, Timeout: s.Timeout, Policy: policy, Now: r.Now}
	c := environment.NewCollection("netops", r.Now())
	data, err := r.collectRuntime(ctx, req, "采集设备回显")
	result.Batch, result.Receipts, result.Freshness = data.Rounds, data.Receipts, data.Freshness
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
		a, saveErr := writeRuntimeArtifact(ctx, st, dev, c, r.env().EnvironmentName(s.profile), o.directory != "")
		if a.Path != "" {
			result.Artifacts = append(result.Artifacts, a)
		}
		if saveErr != nil && ctx.Err() == nil {
			err = errors.Join(err, saveErr)
			result.Success = false
			updateTarget(result, dev.ID, "failed", "storage_failed")
		}
	}
	if e := r.publishReceipts(ctx, s, c, data, result); e != nil {
		return errors.Join(err, e)
	}
	if len(data.Captures) > 0 && err == nil && ctx.Err() == nil {
		err = store.PublishBatchLink(ctx, r.latest(), "commands", st.Root())
	}
	return err
}

func (r Runtime) runtimeStore(ds []device.Device) (ops.Snapshots, error) {
	if r.profile != nil {
		inv, _ := device.New(ds)
		return snapshot.NewFleet(r.profile.CacheDir, inv), nil
	}
	dir, err := r.collectionPath("runtime")
	if err != nil {
		return nil, err
	}
	inv, report := device.New(ds)
	if len(report.Rejected) > 0 {
		return nil, failure.New(failure.CodeInvalid, "runtime inventory")
	}
	return snapshot.NewFleet(dir, inv), nil
}

func writeRuntimeArtifact(ctx context.Context, st *store.Store, dev device.Device, c capture.Capture, environment string, exportText bool) (artifact, error) {
	dir := filepath.Join(st.Root(), dev.Mgmt.String())
	if err := snapshot.WriteExport(ctx, dir, environment, dev, c); err != nil {
		return artifact{}, err
	}
	if !exportText {
		return artifact{}, nil
	}
	var body []byte
	for _, output := range c.Outputs {
		body = append(body, output.Raw...)
		body = append(body, '\n')
	}
	name := filename(dev, ".txt")
	rec, err := st.Write(ctx, name, body)
	a := artifact{Device: dev.ID, Path: name, Bytes: len(body), SHA256: string(evidence.DigestOf(body)), Durable: rec.Durable, Kind: "text", Purpose: commandArtifact, ObservedAt: c.RecordedAt()}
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

func (r Runtime) publishBackups(ctx context.Context, st *store.Store, s settings, started time.Time, result *runResult) error {
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if e := backup.Finish(persist, st, result.Backups); e != nil {
		return e
	}
	layout := r.env()
	if root := layout.DatabaseTarget(layout.EnvironmentName(s.profile)); root != "" {
		var saveErr error
		result.CollectionID, saveErr = environment.PublishBackup(profiles.WithVersionDialects(persist), root, layout.EnvironmentName(s.profile), "netops", st.Root(), started, r.Now())
		if saveErr != nil {
			return saveErr
		}
	}
	return nil
}

func (r Runtime) publishReceipts(ctx context.Context, s settings, c environment.Collection, data ops.Refreshed, result *runResult) error {
	layout := r.env()
	if root := layout.DatabaseTarget(layout.EnvironmentName(s.profile)); root != "" && len(data.Receipts) > 0 {
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		var saveErr error
		c.Devices, saveErr = environment.ReceiptMembers(data.Receipts, data.Captures)
		c.Finished = r.Now()
		if saveErr == nil {
			saveErr = environment.Publish(persist, root, layout.EnvironmentName(s.profile), c)
		}
		if saveErr != nil {
			return saveErr
		}
		result.CollectionID = c.ID
	}
	return nil
}

// collectBoth uses the same frozen inventory, caller limits and publication
// lease. The two stores issue independent evidence IDs. A failed component
// cannot be masked by the subsequent successful read.
func (r Runtime) collectBoth(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, commands []string, st *store.Store, out *runResult) error {
	configs := runResult{Targets: slices.Clone(out.Targets), Success: true}
	configOptions := o
	if o.maxAge > 0 && o.configAge > 0 && o.runtimeAge > 0 {
		configOptions.maxAge, o.maxAge = o.configAge, o.runtimeAge
	}
	configErr := r.backup(ctx, ds, d, s, configOptions, st, &configs)
	if ctx.Err() != nil {
		*out = runResult{Operation: out.Operation, Targets: configs.Targets, CollectionID: configs.CollectionID, Directory: out.Directory, Concurrency: out.Concurrency, Backups: configs.Backups, Artifacts: configs.Artifacts, Success: false}
		return errors.Join(ctx.Err(), configErr)
	}
	runtimeErr := r.collect(ctx, ds, d, s, o, commands, st, out)
	out.Collections = map[string]string{"running_config": configs.CollectionID, "runtime": out.CollectionID}
	out.CollectionID = ""
	out.Components = map[string]any{"running_config": configs.Batch, "runtime": out.Batch}
	out.Batch = nil
	out.Artifacts = append(out.Artifacts, configs.Artifacts...)
	out.Backups = configs.Backups
	out.Success = out.Success && configs.Success && configErr == nil && runtimeErr == nil
	for i, c := range configs.Targets {
		if c.Status != "succeeded" && out.Targets[i].Status == "succeeded" {
			out.Targets[i] = c
		}
	}
	return errors.Join(configErr, runtimeErr)
}

func (s settings) acquisitionPolicy(age time.Duration) cache.Policy {
	policy := cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour}
	if age > 0 {
		policy.Mode, policy.DefaultTTL = cache.ModeAuto, age
		if s.profile != nil {
			policy.Backoff = s.profile.RetryWindow()
		}
	}
	return policy
}
