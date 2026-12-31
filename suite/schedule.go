package suite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

// ScheduleCommand belongs only to the installed CLI, never the MCP catalog.
func ScheduleCommand() *cobra.Command {
	root := &cobra.Command{Use: "schedule", Short: "预览项目采集计划、查询执行记录或运行定时采集",
		Long:    "在 gatework.yml 启用 schedule.enabled，并在环境 collect.modules.<模块>.schedule 选择模块与设备。sample 为独立的人工限时采样，须先预览。",
		Example: "  netops schedule plan --json\n  netops schedule run --once --job swtele.fast\n  netops schedule status"}
	for _, v := range []struct{ name, help string }{{"plan", "预览合并后的任务、触发时间和采集参数"}, {"status", "读取已配置任务最近的结果"}, {"run", "前台按周期采集，或用 --once --job 执行一次"}} {
		var name string
		var once bool
		c := &cobra.Command{Use: v.name, Short: v.help, Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
		ncli.SetResultSchema(c, "netops.schedule."+v.name+".v1")
		c.Flags().StringVar(&name, "job", "", "仅选择一个任务，例如 swtele.fast")
		if v.name == "run" {
			c.Flags().BoolVar(&once, "once", false, "立即执行 --job 指定的一项并退出")
			ncli.SetFlagContract(c.Flag("once"), ncli.FlagContract{Requires: []string{"job"}, Effect: "collect"})
		}
		c.RunE = func(c *cobra.Command, _ []string) error {
			return scheduleAction(c, name, once)
		}
		root.AddCommand(c)
	}
	root.AddCommand(sampleCommand())
	return root
}

func (p *schedulePlan) status(ctx context.Context) error {
	if _, err := os.Stat(p.dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	history, err := p.attempts()
	if err != nil {
		return err
	}
	for i, j := range p.Jobs {
		p.Jobs[i].Receipt, err = patrol.LastReceipt(ctx, p.dir, p.Environment, j.Name, j.scope)
		if err != nil {
			return err
		}
		slot, err := patrol.LastSkip(ctx, p.dir, p.Environment, j.Name, j.scope)
		if err != nil {
			return err
		}
		if !slot.At.IsZero() {
			p.Jobs[i].Skipped = &slot
		}
		p.Jobs[i].Last, err = history.Last(ctx, j.Name, 1)
		if err != nil {
			return err
		}
	}
	return nil
}

func printSchedule(c *cobra.Command, p schedulePlan) error {
	if machine(c) {
		return ncli.WriteCommandResult(c, p, nil)
	}
	out := c.OutOrStdout()
	if _, err := fmt.Fprintf(out, "环境 %s  项目启用 %t  任务 %d\n", p.Environment, p.Enabled, len(p.Jobs)); err != nil {
		return err
	}
	for _, j := range p.Jobs {
		last := "—"
		if len(j.Last) > 0 {
			last = string(j.Last[0].Status) + " " + j.Last[0].Summary
		}
		if j.Receipt != nil {
			last += "  常规回执 " + j.Receipt.State + " " + j.Receipt.At.Format(time.RFC3339)
		}
		if j.Skipped != nil {
			last += "  最近跳过 " + j.Skipped.Reason + " " + j.Skipped.At.Format(time.RFC3339)
		}
		if _, err := fmt.Fprintf(out, "%s  周期 %s (%s)  计划 %s  最近 %s\n  %q\n", j.Name, j.Period, j.Source, j.Next.Format(time.RFC3339), last, j.Args); err != nil {
			return err
		}
	}
	return nil
}

func runSchedule(c *cobra.Command, p schedulePlan, once bool) error {
	history, err := p.attempts()
	if err != nil {
		return err
	}
	lock, err := disk.Lock(c.Context(), filepath.Join(p.dir, "scheduler.lock"), time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// The generic scheduler treats history as optional. Here a missing
	// completion must stop dispatch and must not report a successful --once.
	ctx, cancel := context.WithCancelCause(c.Context())
	defer cancel(nil)
	history.stop = cancel
	logger := slog.New(slog.NewJSONHandler(c.ErrOrStderr(), nil))
	var jobs []job.Job
	for _, task := range p.Jobs {
		jobs = append(jobs, job.Job{Name: task.Name, Spec: task.spec, Timeout: task.bound, Run: func(ctx context.Context) (string, error) {
			summary, err := task.runSlot(ctx, func() (string, error) {
				return p.execute(ctx, exe, task, history, once)
			})
			if !once && patrol.IsDispatchSkip(summary) {
				finish, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
				defer stop()
				save := patrol.RecordSkip(finish, p.dir, p.Environment, task.Name, task.scope, patrol.SkippedSlot{At: time.Now().UTC(), Reason: summary})
				if save != nil {
					logger.WarnContext(ctx, "跳过记录未保存", "job", task.Name)
				}
			}
			if summary == "publication_timeout" || summary == "publication_cancelled" {
				logger.WarnContext(ctx, "跳过本次采集", "job", task.Name, "reason", summary)
			}
			return summary, err
		}})
	}
	s, err := job.NewScheduler(jobs, job.Options{History: history, Source: "netops", Logger: logger})
	if err != nil {
		return err
	}
	if !once {
		if err := s.Run(ctx); !errors.Is(err, context.Canceled) {
			return err
		}
		return context.Cause(ctx)
	}
	record := s.RunNow(ctx, jobs[0])
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if record.Summary == "backoff" {
		return failure.New(failure.CodeBusy, "schedule backoff")
	}
	if record.Status != job.StatusSucceeded {
		return errors.New("schedule: 采集未完成，请使用 schedule status 核对")
	}
	p.Jobs[0].Last = []job.Run{record}
	return printSchedule(c, p)
}

func (p *schedulePlan) execute(ctx context.Context, exe string, task collectionTask, history *attemptHistory, manual bool) (string, error) {
	current, err := readSchedule(ctx, p.Environment, time.Now())
	if err != nil {
		return "policy_changed", err
	}
	active := current.selected(task.Name)
	if !current.Enabled || current.dir != p.dir || len(active) != 1 || !sameTask(task, active[0]) {
		return "policy_changed", failure.New(failure.CodeDrifted, "schedule policy")
	}
	if err := history.begin(ctx, task.Name, time.Now().UTC()); err != nil {
		if errors.Is(err, errScheduleBackoff) {
			return "backoff", failure.New(failure.CodeBusy, "schedule backoff")
		}
		return "history_error", err
	}
	// Re-enter this exact build in a child so the module owns admission,
	// credentials and evidence publication. Never resolve a tool through PATH.
	cmd := exec.CommandContext(ctx, exe, task.Args[1:]...) // #nosec G204 -- os.Executable and a typed collect route, no shell or configurable executable.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = scheduleStopDelay
	if manual {
		err = cmd.Run()
	} else {
		_, err = p.runPublished(ctx, cmd, task)
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return "start_failed", failure.New(failure.CodeInternal, "scheduled collection")
		}
		code := failure.CodeIncomplete
		switch exit.ExitCode() {
		case term.ExitUsage:
			code = failure.CodeInvalid
		case term.ExitInterrupted:
			code = failure.CodeCancelled
		case term.ExitUndecided:
			code = failure.CodeUnconfirmed
		}
		return fmt.Sprintf("exit_%d", exit.ExitCode()), failure.New(code, "scheduled collection")
	}
	// The scheduler reports process success. The separate regular_receipt
	// describes re-use and incomplete evidence without triggering collection retries.
	return "completed", nil
}

func sameTask(a, b collectionTask) bool {
	return a.scope == b.scope && a.Period == b.Period && a.Offset == b.Offset && a.Timeout == b.Timeout && a.retry == b.retry && slices.Equal(a.Args, b.Args)
}

func scheduleAction(c *cobra.Command, name string, once bool) error {
	env, _ := c.Flags().GetString("environment")
	p, err := readSchedule(c.Context(), env, time.Now())
	if err != nil {
		return err
	}
	p.Jobs = p.selected(name)
	if name != "" && len(p.Jobs) == 0 || c.Flags().Changed("job") && name == "" {
		return ncli.WithIssue(ncli.ErrUsage, "job", "invalid_value")
	}
	switch c.Name() {
	case "run":
		if !p.Enabled || len(p.Jobs) == 0 {
			return fmt.Errorf("%w: 请先启用项目和模块采集计划并核对范围", ncli.ErrUsage)
		}
		if once && name == "" || !once && machine(c) {
			return fmt.Errorf("%w: 单次运行需要 --once --job，常驻模式不能用 --json", ncli.ErrUsage)
		}
		return runSchedule(c, p, once)
	case "status":
		if err := p.status(c.Context()); err != nil {
			return err
		}
	}
	return printSchedule(c, p)
}
