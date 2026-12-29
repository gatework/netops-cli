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
	c := &cobra.Command{Use: "maintain", Short: "切换写入端后按 UTC 周期轮替，自动保留最近一次回收前的私有备份", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	f := c.Flags()
	f.StringVar(&schedule, "schedule", "15 3 * * *", "UTC 五段 cron 表达式")
	f.BoolVar(&once, "once", false, "立即执行一次后退出，可用于系统定时器")
	f.BoolVar(&migrated, "writers-migrated", false, "已完成副本恢复演练及全部写入端切换")
	f.BoolVar(&reviewed, "references-verified", false, "已登记外部工件、正式报告和任务引用")
	for _, name := range []string{"writers-migrated", "references-verified"} {
		ncli.SetFlagContract(c.Flag(name), ncli.FlagContract{Required: true})
	}
	historyFlags(c)
	ncli.SetResultSchema(c, "netops.history.maintain.v1")
	c.RunE = func(c *cobra.Command, _ []string) error {
		if !migrated || !reviewed {
			return fmt.Errorf("%w: 需要有效周期、--writers-migrated 和 --references-verified", ncli.ErrUsage)
		}
		spec, err := job.ParseSpec(schedule, time.UTC)
		if err != nil {
			return fmt.Errorf("%w: --schedule: %w", ncli.ErrUsage, err)
		}
		explicit, _ := c.Flags().GetString("environment")
		name, path, p, err := resolveHistory(c.Context(), explicit, c)
		if err != nil {
			return err
		}
		if once {
			out, err := rotateHistory(c.Context(), path, name, p, time.Now().UTC())
			if err != nil {
				return err
			}
			return renderHistory(c, out)
		}
		if machine(c) {
			return fmt.Errorf("%w: 长期任务向标准错误写日志，单次 JSON 请用 --once", ncli.ErrUsage)
		}
		task := job.Job{Name: "history.maintain", Spec: spec, Run: func(ctx context.Context) (string, error) {
			// Never run with a stale policy or switch environments mid-schedule.
			current, target, policy, err := resolveHistory(ctx, explicit, c)
			if err != nil {
				return "", err
			}
			if current != name || target != path || policy.source != p.source || policy.ConfigVersions != p.ConfigVersions || policy.FullDays != p.FullDays || policy.DailyDays != p.DailyDays {
				return "", errors.New("history: environment or retention changed, preview and restart maintenance")
			}
			r, err := rotateHistory(ctx, path, name, policy, time.Now().UTC())
			message := fmt.Sprintf("%s removed=%d", name, r.Summary.Removed)
			if report := r.Summary.CapacityReport; report != nil && report.AfterIssue != "" {
				message += fmt.Sprintf(" capacity_issue=%s", report.AfterIssue)
			}
			return message, err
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
func rotateHistory(ctx context.Context, path, name string, p historyPolicy, now time.Time) (historyResult, error) {
	var zero historyResult
	if err := store.CheckHistoryWriter(ctx, path, name); err != nil {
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
		// Under maintenance.lock the verified stage has replaced the previous
		// slot. The sample taken immediately after commit included both.
		if report := out.Summary.CapacityReport; report != nil && report.SourceAfter != nil {
			report.SourceAfter.BackupBytes = report.Backup.DatabaseBytes
		}
		err = disk.SyncDir(dir)
	}
	return out, err
}
