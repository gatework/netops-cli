package suite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store/disk"
	store "github.com/gatework/netops/v2/store/environment"
)

func historySchedule() *cobra.Command {
	var schedule string
	var migrated, reviewed, once bool
	p := defaultRetention()
	c := &cobra.Command{Use: "maintain", Short: "切换写入端后按 UTC 周期轮替，自动保留最近一次回收前的私有备份", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	f := c.Flags()
	f.StringVar(&schedule, "schedule", "15 3 * * *", "UTC 五段 cron 表达式")
	f.BoolVar(&once, "once", false, "立即执行一次后退出，可用于系统定时器")
	f.BoolVar(&migrated, "writers-migrated", false, "已完成副本恢复演练及全部写入端切换")
	f.BoolVar(&reviewed, "references-verified", false, "已登记外部工件、正式报告和任务引用")
	f.IntVar(&p.FullDays, "full-days", 7, "保留全部批次的天数")
	f.IntVar(&p.DailyDays, "daily-days", 30, "每日有效证据的总保留天数")
	ncli.SetResultSchema(c, "netops.history.maintain.v1")
	c.RunE = func(c *cobra.Command, _ []string) error {
		if !migrated || !reviewed || p.FullDays < 1 || p.DailyDays < p.FullDays || p.DailyDays > 36500 {
			return fmt.Errorf("%w: 需要有效周期、--writers-migrated 和 --references-verified", ncli.ErrUsage)
		}
		spec, err := job.ParseSpec(schedule, time.UTC)
		if err != nil {
			return fmt.Errorf("%w: --schedule: %w", ncli.ErrUsage, err)
		}
		explicit, _ := c.Flags().GetString("environment")
		_, name, path, err := database(c.Context(), explicit)
		if err != nil {
			return err
		}
		if once {
			out, err := rotateHistory(c.Context(), path, name, p, time.Now().UTC())
			if err != nil {
				return err
			}
			if machine(c) {
				return ncli.WriteCommandResult(c, out, nil)
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "%s  移除 %d 批次\n", name, out.Summary.Removed)
			return err
		}
		if machine(c) {
			return fmt.Errorf("%w: 长期任务向标准错误写日志，单次 JSON 请用 --once", ncli.ErrUsage)
		}
		task := job.Job{Name: "history.maintain", Spec: spec, Run: func(ctx context.Context) (string, error) {
			r, err := rotateHistory(ctx, path, name, p, time.Now().UTC())
			return fmt.Sprintf("%s removed=%d", name, r.Summary.Removed), err
		}}
		scheduler, err := job.NewScheduler([]job.Job{task}, job.Options{Logger: slog.New(slog.NewJSONHandler(c.ErrOrStderr(), nil)), Source: "netops"})
		if err != nil {
			return err
		}
		return scheduler.Run(c.Context())
	}
	return c
}

// Use one managed backup slot. A fresh backup is fsynced before pruning.
// On a crash or a failed rotation the staging file is retained for inspection.
// Never remove the operator's rehearsal or explicit prune exports.
func rotateHistory(ctx context.Context, path, name string, p store.Retention, now time.Time) (historyResult, error) {
	var zero historyResult
	if _, err := os.Stat(path); err != nil {
		return zero, err
	}
	dir := filepath.Join(filepath.Dir(path), ".retention", name)
	if err := disk.PrepareDir(dir); err != nil {
		return zero, err
	}
	lock, err := disk.Lock(ctx, filepath.Join(dir, "maintenance.lock"), time.Second)
	if err != nil {
		return zero, err
	}
	defer lock.Close()
	saved := filepath.Join(dir, "before-prune.sqlite")
	stage := filepath.Join(dir, "pending.sqlite")
	if _, err = os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		return zero, errors.New("history: check pending backup before retrying maintenance")
	}
	if info, err := os.Lstat(saved); err == nil {
		if !info.Mode().IsRegular() {
			return zero, disk.ErrUnsafe
		}
		if err := store.VerifyHistory(ctx, saved, name); err != nil {
			return zero, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return zero, err
	}
	out, err := manageHistory(ctx, path, name, "prune", p, store.Hold{}, stage, "", now)
	if err != nil {
		return out, err
	}
	out.Action = "maintain"
	if out.Backup != nil {
		if err = os.Rename(stage, saved); err != nil {
			return out, err
		}
		out.Backup.File = saved
		err = disk.SyncDir(dir)
	}
	return out, err
}
