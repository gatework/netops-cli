package netops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/netops/term"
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
		r.collectionRoot = bootstrap.VersionedDir(bootstrap.ResolvePath(root, ".", r.Home))
		s, path, err := r.load(ctx, *base)
		if err != nil {
			return err
		}
		r.profile = s.profile
		status, err := r.observations(ctx, s.Directory, sel)
		if err != nil {
			return err
		}
		s.Netdisco.CacheMode = string(inventory.CacheOnly)
		inv, err := r.readInventory(ctx, s, func() (map[string]string, error) { return r.loadCredentials(ctx, path, base.envFile) }, false)
		switch {
		case err == nil:
			err = status.coverage(ctx, inv, sel, s.profile)
		case errors.Is(err, errMissingInventory), errors.Is(err, inventory.ErrCacheEmpty):
			err = nil // Standalone backups retain their own durable selection manifest.
		}
		if err != nil {
			return err
		}
		if base.json {
			err = ncli.WriteCommandResult(cmd, status, nil)
		} else {
			err = status.render(cmd.OutOrStdout())
		}
		if err != nil {
			return err
		}
		if status.incomplete() {
			return &exitError{term.ExitError}
		}
		return nil
	}}
	cmd.Flags().StringVar(&root, "collection-dir", "", "本工具批次与采集目录")
	return cmd
}

func (s *collectionObservations) coverage(ctx context.Context, inv *device.Inventory, sel device.Selector, profile *bootstrap.Environment) error {
	var fleet *snapshot.Fleet
	var configs *archive.Archive
	if profile != nil {
		s.Environment = profile.Name
		fleet = snapshot.NewFleet(profile.CacheDir, inv)
		var err error
		configs, err = archive.OpenExisting(filepath.Join(profile.CacheDir, "configurations"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	covered := make(map[string]bool)
	for _, rec := range s.Runtime {
		if d, ok := inv.ByAddr(rec.Device.Mgmt); ok && matchesDevice(rec.Device, d) && receiptFailure(rec) == "" {
			covered[d.ID] = true
		}
	}
	if s.Backup != nil {
		for _, rec := range s.Backup.Records {
			if d, ok := inv.ByAddr(rec.Host); ok && rec.Matches(d) && rec.Status == backup.StatusAvailable {
				covered[d.ID] = true
			}
		}
	}
	s.Devices = []coverageRow{}
	for _, d := range inv.Select(sel) {
		row := coverageRow{Device: d.ID, Covered: covered[d.ID]}
		if fleet != nil {
			if err := row.sharedCoverage(ctx, d, fleet, configs); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				row.Failure = failure.CodeStorage
			}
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

func (r Runtime) observations(ctx context.Context, runs string, sel device.Selector) (collectionObservations, error) {
	status := collectionObservations{Directory: r.latest()}
	if r.collectionRoot != "" {
		runs = filepath.Join(r.collectionRoot, "runs")
	}
	dir, err := openBackupAttempt(ctx, runs, status.Directory)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return status, err
	}
	if dir != nil {
		available, err := selectedBackups(ctx, dir, sel)
		if err != nil {
			return status, err
		}
		if available.Counts.Selected > 0 {
			status.Backup = &available
		}
	}
	path := filepath.Join(status.Directory, "runtime")
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return status, nil
	} else if err != nil {
		return status, err
	}
	snap, err := snapshot.Open(path)
	if err != nil {
		return status, err
	}
	hosts, err := snap.StatusHosts()
	if err != nil {
		return status, err
	}
	for _, addr := range hosts {
		if !sel.MayMatchAddress(addr) {
			continue
		}
		rec, ok, err := runtimeReceipt(ctx, snap, addr)
		if err != nil {
			return status, err
		}
		if ok {
			dev, match, err := selectedDevice(ctx, sel, rec.Device, path, nil)
			if err != nil {
				return status, err
			}
			if match {
				rec.Device = dev
				rec.Device.Labels = nil
				status.Runtime = append(status.Runtime, rec)
			}
		}
	}
	return status, ctx.Err()
}

func selectedBackups(ctx context.Context, dir *backup.Directory, sel device.Selector) (backup.Observations, error) {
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

func runtimeReceipt(ctx context.Context, snap *snapshot.Store, addr netip.Addr) (cache.Receipt, bool, error) {
	st, _, err := snap.Status(ctx, addr)
	if err != nil {
		return cache.Receipt{}, false, err
	}
	if st.Receipt != nil {
		return *st.Receipt, true, nil
	}
	dev := device.Device{ID: addr.String(), Mgmt: addr}
	if st.Failed() {
		return cache.Receipt{Device: dev, Source: cache.SourceUnavailable, Failure: st.Failure}, true, nil
	}
	c, ok, err := snap.Load(ctx, addr)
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
