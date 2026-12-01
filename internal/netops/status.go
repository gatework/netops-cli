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
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/netops/term"
)

type collectionObservations struct {
	Directory string               `json:"directory"`
	Backup    *backup.Observations `json:"backup,omitempty"`
	Runtime   []cache.Receipt      `json:"runtime,omitempty"`
}

func (r Runtime) collectionStatus(ctx context.Context, base *options) *cobra.Command {
	group := &cobra.Command{Use: "collection", GroupID: "collect", Short: "查看采集证据"}
	var root string
	cmd := &cobra.Command{Use: "status", Short: "查看配置备份和运行态的采集回执", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return err
		}
		r.collectionRoot = bootstrap.ResolvePath(root, ".", r.Home)
		s, _, _, err := r.load(ctx, *base)
		if err != nil {
			return err
		}
		status, err := r.observations(ctx, s.Directory, sel)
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
	cmd.Flags().StringVar(&root, "collection-dir", "", "采集根目录")
	cmd.Flags().StringArray("select", nil, "包含匹配的采集记录，可重复")
	group.AddCommand(cmd)
	return group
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
			dev, match, err := selectedDevice(ctx, sel, rec.Device, path)
			if err != nil {
				return status, err
			}
			if match {
				rec.Device = dev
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

func (s collectionObservations) incomplete() bool {
	if s.Backup == nil && len(s.Runtime) == 0 || s.Backup != nil && s.Backup.Counts.Available != s.Backup.Counts.Selected {
		return true
	}
	for _, rec := range s.Runtime {
		if receiptFailure(rec) != "" {
			return true
		}
	}
	return false
}

func (s collectionObservations) render(w io.Writer) error {
	if err := term.Printf(w, "采集目录 %s\n", term.SingleLine(s.Directory)); err != nil {
		return err
	}
	if s.Backup != nil {
		c := s.Backup.Counts
		if err := term.Printf(w, "配置备份 %d/%d 台可用，缺失 %d，无效 %d，冲突 %d，最近观测 %s\n", c.Available, c.Selected, c.Missing, c.Invalid, c.Conflicts, term.Time(s.Backup.Newest)); err != nil {
			return err
		}
	}
	if len(s.Runtime) == 0 {
		if s.Backup == nil {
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
