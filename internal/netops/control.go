package netops

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

// Control commands never construct a credential loader or an online client.
func (r Runtime) controlProfile(ctx context.Context) (*bootstrap.Environment, error) {
	env := r.env()
	if !env.Managed() {
		return nil, bootstrap.FieldError("GATEWORK_HOME")
	}
	p, err := env.ReadEnvironment(ctx, "", "")
	if err != nil {
		return nil, err
	}
	if p == nil || p.Paths.Dir == "" {
		return nil, bootstrap.FieldError("environment")
	}
	if err := bootstrap.CheckManagedPath(p.Paths.Dir, p.Paths.AdmissionDir()); err != nil {
		return nil, err
	}
	return p, nil
}

func controlResult(cmd *cobra.Command, v any) error {
	if machine, _ := cmd.Flags().GetBool("json"); machine {
		return ncli.WriteCommandResult(cmd, v, nil)
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(v)
}

type effectiveReport struct {
	Environment string                         `json:"environment"`
	Modules     []bootstrap.ResolvedCollection `json:"modules"`
}

func (r Runtime) explain(cmd *cobra.Command, module string, diff bool) error {
	profile, err := r.controlProfile(cmd.Context())
	if err != nil {
		return err
	}
	requested, _ := cmd.Flags().GetInt("parallel")
	if cmd.Flags().Changed("parallel") && (requested <= 0 || requested > 500) {
		return ncli.WithIssue(ncli.ErrUsage, "parallel", "invalid_value")
	}
	names := []string{"netops", "swtele", "baseline", "fabric", "wireless", "firemon"}
	if module != "" {
		names = []string{module}
	}
	report := effectiveReport{Environment: profile.Name}
	for _, name := range names {
		disabled, _ := cmd.Flags().GetBool("no-settings")
		policy, err := profile.ExplainCollection(cmd.Context(), name, requested, disabled)
		if err != nil {
			return err
		}
		report.Modules = append(report.Modules, policy)
	}
	if diff {
		type change struct {
			Module  string `json:"module"`
			Field   string `json:"field"`
			Default string `json:"builtin"`
			Value   string `json:"value"`
			Source  string `json:"source"`
		}
		changes := []change{}
		for _, current := range report.Modules {
			defaults, _ := (*bootstrap.Environment)(nil).ResolveCollection(current.Module, 0)
			add := func(field string, a, b any) {
				if a != b {
					changes = append(changes, change{current.Module, field, fmt.Sprint(a), fmt.Sprint(b), current.Sources[field]})
				}
			}
			add("collect.parallel", defaults.ModuleParallel, current.ModuleParallel)
			add("collect.max_parallel", defaults.MaxParallel, current.MaxParallel)
			add("collect.device_timeout", defaults.DeviceTimeout, current.DeviceTimeout)
			add("ssh.login_timeout", defaults.LoginTimeout, current.LoginTimeout)
			add("ssh.command_timeout", defaults.CommandTimeout, current.CommandTimeout)
			add("freshness.fast", defaults.FastTTL, current.FastTTL)
			add("refresh.mode", defaults.RefreshMode, current.RefreshMode)
			add("refresh.retry_after", defaults.RetryAfter, current.RetryAfter)
			add("history.config_versions", defaults.ConfigVersions, current.ConfigVersions)
			add("history.full_days", defaults.FullDays, current.FullDays)
			add("history.daily_days", defaults.DailyDays, current.DailyDays)
			add("freshness.runtime", defaults.RuntimeTTL, current.RuntimeTTL)
			add("freshness.running_config", defaults.ConfigTTL, current.ConfigTTL)
		}
		return controlResult(cmd, map[string]any{"environment": profile.Name, "changes": changes})
	}
	if machine, _ := cmd.Flags().GetBool("json"); machine {
		return controlResult(cmd, report)
	}
	for _, p := range report.Modules {
		if err = term.Printf(cmd.OutOrStdout(), "%s / %s  请求 %d  模块默认 %d  环境上限 %d  生效 %d  来源 %s  限制 %v\n设备 %s  登录 %s  命令 %s  快速指标 %s  运行态 %s  运行配置 %s  刷新 %s  退避 %s  版本 %d  全量 %d 天  每日 %d 天\n", profile.Name, p.Module, p.Requested, p.ModuleParallel, p.MaxParallel, p.Parallel, p.Source, p.Limits, p.DeviceTimeout, p.LoginTimeout, p.CommandTimeout, p.FastTTL, p.RuntimeTTL, p.ConfigTTL, p.RefreshMode, p.RetryAfter, p.ConfigVersions, p.FullDays, p.DailyDays); err != nil {
			return err
		}
	}
	return nil
}
func (r Runtime) addControls(root, group *cobra.Command) {
	show, _, _ := group.Find([]string{"show"})
	original := show.RunE
	show.Flags().Bool("effective", false, "按模块显示实际只读采集额度、超时和证据时效")
	show.RunE = func(c *cobra.Command, args []string) error {
		if effective, _ := c.Flags().GetBool("effective"); effective {
			return r.explain(c, "", false)
		}
		return original(c, args)
	}
	for _, name := range []string{"explain", "diff"} {
		var module string
		cmd := &cobra.Command{Use: name, Args: cobra.NoArgs, Short: "查看采集设置的来源或相对内置值的差异", RunE: func(c *cobra.Command, _ []string) error {
			if name == "explain" && module == "" {
				return ncli.WithIssue(ncli.ErrUsage, "module", "required")
			}
			return r.explain(c, module, name == "diff")
		}}
		cmd.Flags().StringVar(&module, "module", "", "设备采集模块")
		if name == "explain" {
			cmd.Flags().Int("parallel", 0, "模拟当前命令的并发请求")
		}
		group.AddCommand(cmd)
	}
	doctor := &cobra.Command{Use: "doctor", Short: "离线诊断"}
	doctor.AddCommand(&cobra.Command{Use: "collection", Args: cobra.NoArgs, Short: "检查本机采集设置与工作目录，不探测设备", RunE: func(cmd *cobra.Command, _ []string) error {
		if _, err := doctorReport(cmd.Context(), r.layoutCheck().env()); err != nil {
			return err
		}
		p, err := r.controlProfile(cmd.Context())
		if err != nil {
			return err
		}
		entries, err := admission.List(cmd.Context(), p.Paths.AdmissionDir())
		if err != nil {
			return err
		}
		return controlResult(cmd, map[string]any{"environment": p.Name, "layout_version": bootstrap.LayoutVersion, "scope": "local_environment", "jobs": entries, "device_connectivity": "not_checked"})
	}})
	root.AddCommand(r.jobsCommand(), doctor)
}

func (r Runtime) jobsCommand() *cobra.Command {
	jobs := &cobra.Command{Use: "jobs", Short: "查看或取消当前环境的本机采集任务"}
	for _, verb := range []string{"list", "show", "cancel"} {
		cmd := &cobra.Command{Use: verb + " [job-id]", Args: cobra.ExactArgs(1), Short: "按任务 ID 操作本机采集", RunE: func(c *cobra.Command, args []string) error {
			ctx := c.Context()
			p, err := r.controlProfile(ctx)
			if err != nil {
				return err
			}
			dir := p.Paths.AdmissionDir()
			switch verb {
			case "list":
				entries, err := admission.List(ctx, dir)
				if err != nil {
					return err
				}
				return controlResult(c, map[string]any{"environment": p.Name, "jobs": entries})
			case "cancel":
				if err = admission.Cancel(ctx, dir, args[0]); err != nil {
					return err
				}
				return controlResult(c, map[string]any{"job_id": args[0], "cancel_requested": true})
			default:
				entry, err := admission.Show(ctx, dir, args[0])
				if err != nil {
					return err
				}
				return controlResult(c, entry)
			}
		}}
		if verb == "list" {
			cmd.Args = cobra.NoArgs
			cmd.Use = "list"
		}
		jobs.AddCommand(cmd)
	}
	return jobs
}
