package netops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

type coverageRow struct {
	FailedAnswers        int           `json:"failed_answers,omitempty"`
	Failure              failure.Code  `json:"failure,omitempty"`
	Device               string        `json:"device"`
	Covered              bool          `json:"covered"`
	Answers              int           `json:"answers"`
	RecordedAt           time.Time     `json:"recorded_at,omitzero"`
	Configuration        *archive.Head `json:"configuration,omitempty"`
	Attempt              *cache.Status `json:"attempt,omitempty"`
	ConfigurationAttempt *cache.Status `json:"configuration_attempt,omitempty"`
}
type collectionObservations struct {
	Environment string               `json:"environment,omitempty"`
	Devices     []coverageRow        `json:"devices"`
	Directory   string               `json:"directory"`
	Backup      *backup.Observations `json:"backup,omitempty"`
	Runtime     []cache.Receipt      `json:"runtime,omitempty"`
}

func (r Runtime) cacheStatus(base *options) *cobra.Command {
	var root string
	cmd := &cobra.Command{Use: "status", Short: "按清单核对配置备份、运行回显和最近采集结果", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		ctx := cmd.Context()
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return err
		}
		if r.env().Managed() && root != "" {
			return bootstrap.ErrConfig
		}
		r.collectionRoot = bootstrap.VersionedDir(bootstrap.ResolvePath(root, ".", r.Home))
		s, path, err := r.load(ctx, *base)
		if err != nil {
			return err
		}
		r.profile = s.profile
		s.Netdisco.CacheMode = string(inventory.CacheOnly)
		inv, err := r.readInventory(ctx, s, r.commandCredentials(ctx, s, path, *base), historyOnly)
		if s.profile == nil && (errors.Is(err, errMissingInventory) || errors.Is(err, inventory.ErrCacheEmpty)) {
			// A historical receipt cannot grant present-day access to a
			// device when the caller needs inventory-based authorization.
			if allow := operator.DeviceAuthorization(ctx); allow != nil && !allow("netops", device.Device{}) {
				return operator.ErrDenied
			}
			inv, err = snapshot.Discover(ctx, r.topologySnapshot())
		}
		if err != nil {
			return err
		}
		if s.emptyLocalInventory(ctx, inv, sel) {
			return r.emptyCacheStatus(cmd, s.profile, base.json)
		}
		status, err := r.observations(ctx, s.Directory, inv, sel)
		if err == nil && inv.Len() > 0 {
			err = status.coverage(ctx, inv, sel, s.profile)
		}
		if err != nil {
			return err
		}
		return status.write(cmd, base.json)
	}}
	cmd.Flags().StringVar(&root, "collection-dir", "", "本工具批次与采集目录")
	return cmd
}

func (s *collectionObservations) write(cmd *cobra.Command, machine bool) error {
	var err error
	if machine {
		err = ncli.WriteCommandResult(cmd, *s, nil)
	} else {
		err = s.render(cmd.OutOrStdout())
	}
	if err != nil {
		return err
	}
	if s.incomplete() {
		return &exitError{term.ExitError}
	}
	return nil
}

// A valid, empty local inventory is normal just after init. An empty
// selection or a restricted view does not establish that the inventory is empty.
func (s settings) emptyLocalInventory(ctx context.Context, inv *device.Inventory, sel device.Selector) bool {
	return s.profile != nil && s.profile.Paths.Dir != "" && inv.Len() == 0 && sel.Empty() &&
		s.Netdisco.URL == "" && operator.DeviceAuthorization(ctx) == nil
}

func (r Runtime) emptyCacheStatus(cmd *cobra.Command, profile *bootstrap.Environment, machine bool) error {
	if machine {
		return ncli.WriteCommandResult(cmd, collectionObservations{
			Directory: r.latest(), Environment: profile.Name, Devices: []coverageRow{},
		}, nil)
	}
	return term.Printf(cmd.OutOrStdout(), "环境 %s 的清单为空，请先在 %s 添加设备。\n", profile.Name, term.SingleLine(profile.Inventory))
}

func (s *collectionObservations) coverage(ctx context.Context, inv *device.Inventory, sel device.Selector, profile *bootstrap.Environment) error {
	root := filepath.Join(s.Directory, "runtime")
	var configs *archive.Archive
	if profile != nil {
		s.Environment = profile.Name
		root = profile.CacheDir
		var err error
		configs, err = archive.OpenExisting(profile.Storage().Configurations)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	fleet := snapshot.NewFleet(root, inv)
	covered := make(map[string]bool)
	if s.Backup != nil {
		for _, rec := range s.Backup.Records {
			if d, ok := inv.ByAddr(rec.Host); ok && rec.Matches(d) && rec.Status == backup.StatusAvailable {
				covered[d.ID] = true
			}
		}
	}
	s.Devices = []coverageRow{}
	allow := operator.DeviceAuthorization(ctx)
	for _, d := range inv.All() {
		if allow != nil && !allow("netops", d.Clone()) {
			continue
		}
		dev, match, err := selectedDevice(ctx, sel, d, root, nil)
		if err != nil {
			return err
		}
		if !match {
			continue
		}
		row := coverageRow{Device: dev.ID, Covered: covered[dev.ID]}
		if profile != nil {
			err = row.sharedCoverage(ctx, dev, fleet, configs)
		} else {
			err = s.runtimeCoverage(ctx, dev, fleet, &row)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			row.Failure = failure.CodeStorage
		}
		s.Devices = append(s.Devices, row)
	}
	return ctx.Err()
}

func (row *coverageRow) sharedCoverage(ctx context.Context, d device.Device, fleet *snapshot.Fleet, configs *archive.Archive) error {
	c, _, err := fleet.Load(ctx, d.Mgmt)
	if err != nil {
		return err
	}
	for _, out := range c.Outputs {
		if out.OK() {
			row.Answers++
		} else {
			row.FailedAnswers++
		}
	}
	row.RecordedAt = c.RecordedAt()
	if st, ok, err := fleet.Status(ctx, d.Mgmt); err != nil {
		return err
	} else if ok {
		row.Attempt = cache.StatusForReport(&st)
	}
	if configs != nil {
		head, st, err := configs.Status(ctx, store.DeviceKey(d, d.Labels["view"]))
		if err != nil && !errors.Is(err, archive.ErrNotFound) {
			return err
		}
		row.Configuration, row.ConfigurationAttempt = head, cache.StatusForReport(st)
	}
	row.Covered = row.Covered || row.Answers > 0 || row.Configuration != nil
	return nil
}

func (r Runtime) observations(ctx context.Context, runs string, inv *device.Inventory, sel device.Selector) (collectionObservations, error) {
	status := collectionObservations{Directory: r.latest()}
	if r.collectionRoot != "" {
		runs = filepath.Join(r.collectionRoot, "runs")
	}
	dir, err := openBackupAttempt(ctx, runs, status.Directory)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return status, err
	}
	if dir != nil {
		available, err := selectedBackups(ctx, dir, inv, sel)
		if err != nil {
			return status, err
		}
		if available.Counts.Selected > 0 {
			status.Backup = &available
		}
	}
	return status, ctx.Err()
}

func selectedBackups(ctx context.Context, dir *backup.Directory, inv *device.Inventory, sel device.Selector) (backup.Observations, error) {
	if allow := operator.DeviceAuthorization(ctx); allow != nil {
		// Check both the current grant and the recorded identity before
		// verification opens a body. Reassigned addresses cannot inherit
		// an old device's evidence or contribute to coverage totals.
		return dir.VerifiedObservations(ctx, func(row backup.Record) bool {
			current, ok := inv.ByAddr(row.Host)
			recorded := row.Device()
			if !ok || recorded.Platform == "" || !row.Matches(current) || !allow("netops", current.Clone()) || !allow("netops", recorded) {
				return false
			}
			return sel.MatchNames(current, row.Name)
		})
	}
	if sel.Empty() {
		return dir.VerifiedObservations(ctx, nil)
	}
	rows, err := batchTargets(ctx, dir.Root())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return backup.Observations{}, err
	}
	identities := make(map[netip.Addr]device.Device, len(rows))
	for _, t := range rows {
		identities[t.Device.Mgmt] = t.Device
	}
	return dir.VerifiedObservations(ctx, func(row backup.Record) bool {
		if d, ok := identities[row.Host]; ok {
			return sel.MatchNames(d, row.Name)
		}
		return sel.Match(row.Device())
	})
}

// A final failed attempt supersedes an older published backup even when no
// new usable file could be published under latest.
func openBackupAttempt(ctx context.Context, runs, latest string) (*backup.Directory, error) {
	path, err := backup.LatestAttempt(ctx, runs)
	if errors.Is(err, fs.ErrNotExist) {
		path = filepath.Join(latest, "backup")
	} else if err != nil {
		return nil, err
	}
	return backup.Open(ctx, path)
}

func (s *collectionObservations) runtimeCoverage(ctx context.Context, d device.Device, fleet *snapshot.Fleet, row *coverageRow) error {
	rec, ok, err := runtimeReceipt(ctx, fleet, d)
	if err != nil || !ok {
		return err
	}
	if rec.DeviceKey() != cache.DeviceKey(d, d.Labels["view"]) {
		return snapshot.ErrCorrupt
	}
	row.Covered = row.Covered || receiptFailure(rec) == ""
	rec.Device = d
	rec.Device.Labels = nil
	s.Runtime = append(s.Runtime, rec)
	return nil
}

func runtimeReceipt(ctx context.Context, snap *snapshot.Fleet, dev device.Device) (cache.Receipt, bool, error) {
	st, _, err := snap.Status(ctx, dev.Mgmt)
	if err != nil {
		return cache.Receipt{}, false, err
	}
	if st.Receipt != nil {
		return *st.Receipt, true, nil
	}
	if st.Failed() {
		return cache.Receipt{Device: dev, Source: cache.SourceUnavailable, Failure: st.Failure}, true, nil
	}
	c, ok, err := snap.Load(ctx, dev.Mgmt)
	if err != nil || !ok {
		return cache.Receipt{}, false, err
	}
	var commands []string
	for _, output := range c.Outputs {
		commands = append(commands, output.Command)
	}
	rec := ops.Receipt(dev, ops.CommandSet{"commands": commands}, []evidence.Dimension{"commands"}, c, cache.SourceStored, nil)
	rec.Stored = true
	return rec, true, nil
}

func receiptFailure(rec cache.Receipt) failure.Code {
	if rec.Failure != "" {
		return rec.Failure
	}
	if len(rec.Dimensions) == 0 {
		return failure.CodeIncomplete
	}
	for _, dim := range rec.Dimensions {
		if !dim.Status.Complete() {
			return failure.CodeIncomplete
		}
	}
	return failure.CodeUnset
}

func (s *collectionObservations) incomplete() bool {
	for _, row := range s.Devices {
		if !row.Covered || row.FailedAnswers > 0 || row.Failure != "" || row.Attempt != nil && row.Attempt.Failed() || row.ConfigurationAttempt != nil && row.ConfigurationAttempt.Failed() {
			return true
		}
	}
	if s.Devices != nil && len(s.Devices) == 0 {
		return true
	}
	if len(s.Devices) == 0 && s.Backup == nil && len(s.Runtime) == 0 || s.Backup != nil && s.Backup.Counts.Available != s.Backup.Counts.Selected {
		return true
	}
	for _, rec := range s.Runtime {
		if receiptFailure(rec) != "" {
			return true
		}
	}
	return false
}

func (s *collectionObservations) render(w io.Writer) error {
	if err := term.Printf(w, "采集目录 %s\n", term.SingleLine(s.Directory)); err != nil {
		return err
	}
	if s.Backup != nil {
		c := s.Backup.Counts
		if err := term.Printf(w, "配置备份 %d/%d 台可用，缺失 %d，无效 %d，冲突 %d，最近观测 %s\n", c.Available, c.Selected, c.Missing, c.Invalid, c.Conflicts, term.Time(s.Backup.Newest)); err != nil {
			return err
		}
	}
	if len(s.Devices) > 0 {
		if err := renderCoverage(w, s.Devices); err != nil {
			return err
		}
	}
	if len(s.Runtime) == 0 {
		if s.Backup == nil && len(s.Devices) == 0 {
			return term.Printf(w, "所选范围暂无采集证据，请运行 netops collect\n")
		}
		return nil
	}
	table := term.NewTable("设备", "运行态采集", "完整维度", "最近观测", "原因")
	texts := term.Chinese()
	sources := map[cache.Source]string{cache.SourceCollected: "本次采集", cache.SourceStored: "已存证据", cache.SourceReused: "有效期内复用", cache.SourceUnavailable: "无可用证据"}
	for _, rec := range s.Runtime {
		var newest time.Time
		complete := 0
		for _, dim := range rec.Dimensions {
			if dim.Status.Complete() {
				complete++
			}
			if dim.ObservedAt.After(newest) {
				newest = dim.ObservedAt
			}
		}
		table.Add(rec.Device.Label(), sources[rec.Source], fmt.Sprintf("%d/%d", complete, len(rec.Dimensions)), term.Time(newest), texts.Text(string(receiptFailure(rec))))
	}
	remaining, err := table.Render(w, 20)
	if err != nil || remaining == 0 {
		return err
	}
	return term.Printf(w, "另有 %d 台，使用 --select 筛选或 --format json 查看全部\n", remaining)
}

func renderCoverage(w io.Writer, rows []coverageRow) error {
	table := term.NewTable("设备", "覆盖", "成功回显", "最近回显", "配置观测", "最近失败")
	for _, row := range rows {
		state := "缺少证据"
		if row.Covered {
			state = "可用"
		}
		var configAt time.Time
		if row.Configuration != nil {
			configAt = row.Configuration.Checked
		}
		code := row.Failure
		if row.Attempt != nil && row.Attempt.Failed() {
			code = row.Attempt.Failure
		}
		if row.ConfigurationAttempt != nil && row.ConfigurationAttempt.Failed() {
			code = row.ConfigurationAttempt.Failure
		}
		if row.FailedAnswers > 0 && code == "" {
			code = failure.CodeIncomplete
		}
		table.Add(row.Device, state, fmt.Sprint(row.Answers), term.Time(row.RecordedAt), term.Time(configAt), term.Chinese().Text(string(code)))
	}

	_, err := table.Render(w, 0)
	return err
}
