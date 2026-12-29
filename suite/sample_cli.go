package suite

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"
)

func sampleCommand() *cobra.Command {
	root := &cobra.Command{Use: "sample", Short: "按工单限时采样，独立于常规定时开关", Long: "先用 plan 离线预览，再由有采集权限的操作员用 run 确认。每 5 分钟采一次，15 分钟自动停止，最多 4 台。Fabric 每轮读取运行配置，须单独同意。", Example: "  netops schedule sample plan --module swtele --ticket INC-001 --device sw01\n  netops schedule sample status --id ID"}
	for _, spec := range []struct{ action, help string }{
		{"plan", "离线预览设备、范围和摘要"}, {"run", "确认摘要后立即采样，按 Ctrl-C 提前结束"}, {"status", "离线查询各轮结果和证据批次"},
	} {
		action, help := spec.action, spec.help
		var opts sampleOptions
		c := &cobra.Command{Use: action, Short: help, Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
		ncli.SetResultSchema(c, "netops.schedule.sample."+action+".v1")
		f := c.Flags()
		if action == "status" {
			f.StringVar(&opts.id, "id", "", "采样执行 ID")
			ncli.SetFlagContract(f.Lookup("id"), ncli.FlagContract{Required: true})
		} else {
			f.StringVar(&opts.plan.Module, "module", "", "swtele、wireless 或 fabric")
			ncli.SetChoices(f.Lookup("module"), "swtele", "wireless", "fabric")
			f.StringVar(&opts.plan.Ticket, "ticket", "", "工单号，例如 INC-001")
			f.StringArrayVar(&opts.plan.Devices, "device", nil, "静态清单中的设备 ID，可重复指定，最多 4 台")
			for _, name := range []string{"module", "ticket", "device"} {
				ncli.SetFlagContract(f.Lookup(name), ncli.FlagContract{Required: true})
			}
			if action == "run" {
				f.StringVar(&opts.confirm, "confirm", "", "已审阅的完整预览摘要")
				f.BoolVar(&opts.allow, "allow-running-config", false, "同意 Fabric 每轮读取运行配置")
				ncli.SetFlagContract(f.Lookup("confirm"), ncli.FlagContract{Required: true, Effect: "collect"})
			}
		}
		c.RunE = opts.execute
		root.AddCommand(c)
	}
	return root
}

type sampleOptions struct {
	plan        samplePlan
	confirm, id string
	allow       bool
}

func (o *sampleOptions) execute(c *cobra.Command, _ []string) error {
	action := c.Name()
	env, _ := c.Flags().GetString("environment")
	if action == "status" {
		id := o.id
		if !sampleID.MatchString(id) {
			return fmt.Errorf("%w: --id 需要 32 位小写十六进制执行 ID", ncli.ErrUsage)
		}
		r, err := readSample(c.Context(), env, id)
		if err != nil {
			return err
		}
		return printSample(c, r)
	}
	p := o.plan
	p.Environment = env
	plan, err := p.resolve(c.Context())
	if err != nil {
		return err
	}
	if action == "plan" {
		return printSamplePlan(c, plan)
	}
	if err = ncli.ConfirmDigest(plan.Digest, o.confirm); err != nil {
		return err
	}
	if o.allow != plan.Config {
		return fmt.Errorf("%w: 仅 Fabric 必须显式同意每轮读取运行配置 --allow-running-config", ncli.ErrUsage)
	}
	r, err := plan.run(c.Context(), func(id string) {
		fmt.Fprintf(c.ErrOrStderr(), "netops schedule sample status --environment %s --id %s\n", plan.Environment, id)
	})
	if err != nil {
		if failure.Primary(err) == failure.CodeBusy && failure.Reason(err) == "sample_active" {
			return term.WithIssue(err, term.Issue{Code: "operation_failed", Reason: "sample_active"})
		}
		return err
	}
	if err = printSample(c, r); err != nil {
		return err
	}
	if r.State != "completed" {
		return reportedExitError("partial")
	}
	return nil
}

func printSamplePlan(c *cobra.Command, plan samplePlan) error {
	if machine(c) {
		return ncli.WriteCommandResult(c, plan, nil)
	}
	extra := ""
	if plan.Config {
		extra = " --allow-running-config"
		fmt.Fprintln(c.OutOrStdout(), "注意：Fabric 每轮都会读取运行配置，核准后再执行。")
	}
	_, err := fmt.Fprintf(c.OutOrStdout(), "环境 %s  工单 %s  每 5 分钟一次，共 3 轮，15 分钟后停止\n维度 %s\n审阅后执行 netops schedule sample run --environment %s --module %s --ticket %s --device %s --confirm %s%s\n", plan.Environment, plan.Ticket, strings.Join(plan.Dimensions, ", "), plan.Environment, plan.Module, plan.Ticket, strings.Join(plan.Devices, " --device "), plan.Digest, extra)
	return err
}

func printSample(c *cobra.Command, r sampleReceipt) error {
	if machine(c) {
		return ncli.WriteCommandResult(c, r, nil)
	}
	out := c.OutOrStdout()
	if _, err := fmt.Fprintf(out, "%s  %s  %s  %d/%d  截止 %s\n", r.ID, r.Module, r.State, len(r.Slots), sampleRounds, r.Deadline); err != nil {
		return err
	}
	for i, s := range r.Slots {
		if _, err := fmt.Fprintf(out, "第 %d 轮  %s  %s\n", i+1, s.State, s.Collection); err != nil {
			return err
		}
	}
	return nil
}
