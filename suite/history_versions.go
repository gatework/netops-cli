package suite

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/net-connector/profiles"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	store "github.com/gatework/netops/v2/store/environment"
)

func historyVersions() *cobra.Command {
	c := &cobra.Command{Use: "versions", Short: "查看每台设备最近的配置变化和确认时间，含当前版本", Example: "  netops history versions --select id=leaf-a --json", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	ncli.SetResultSchema(c, "netops.history.versions.v1")
	var include, exclude []string
	c.Flags().StringArrayVar(&include, "select", nil, "选择设备，支持 id=、站点或地址")
	c.Flags().StringArrayVar(&exclude, "exclude", nil, "排除设备")
	c.Flags().Int("config-versions", defaultRetention().ConfigVersions, "覆盖显示版本数，含当前版本")
	c.RunE = func(c *cobra.Command, _ []string) error {
		scope, err := parseDeviceScope(input{"select": include, "exclude": exclude})
		if err != nil {
			return err
		}
		explicit, _ := c.Flags().GetString("environment")
		name, path, p, err := resolveHistory(c.Context(), explicit, c)
		if err != nil {
			return err
		}
		versions, err := store.ConfigurationVersions(c.Context(), path, name, scope.selector, p.ConfigVersions)
		if err != nil {
			return err
		}
		if machine(c) {
			return ncli.WriteCommandResult(c, input{"environment": name, "config_versions": p.ConfigVersions, "versions": versions}, nil)
		}
		for _, r := range versions {
			if _, err = fmt.Fprintf(c.OutOrStdout(), "%s  %s  %s  %s  %d B\n", r.Device, r.First, r.Last, r.Collection, r.Bytes); err != nil {
				return err
			}
		}
		return nil
	}
	return c
}

func historyIndex() *cobra.Command {
	c := &cobra.Command{Use: "index", Short: "预览配置索引升级，停写后备份并执行",
		Example: "  netops history index --dry-run\n  netops history index --apply --writers-stopped --digest HASH --backup NEW.sqlite", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	ncli.SetResultSchema(c, "netops.history.index.v1")
	ncli.SetPreviewSchema(c, "netops.history.index.preview.v1")
	var backup, digest string
	var apply, preview, stopped bool
	flags := c.Flags()
	flags.StringVar(&backup, "backup", "", "迁移前私有备份的新文件")
	flags.StringVar(&digest, "digest", "", "对应 --dry-run 的预览摘要")
	flags.BoolVar(&preview, "dry-run", false, "只读核验并预览索引升级")
	flags.BoolVar(&apply, "apply", false, "备份并执行预览的升级")
	flags.BoolVar(&stopped, "writers-stopped", false, "已停止所有写入和定时任务")
	ncli.SetFlagContract(c.Flag("apply"), ncli.FlagContract{Effect: "operator", Requires: []string{"backup", "digest", "writers-stopped"}, Exclusive: []string{"dry-run"}})
	ncli.SetFlagContract(c.Flag("dry-run"), ncli.FlagContract{Effect: "offline_read", Exclusive: []string{"apply", "backup", "digest", "writers-stopped"}})
	c.RunE = func(c *cobra.Command, _ []string) error {
		switch {
		case preview && !apply && backup == "" && digest == "" && !stopped:
		case !preview && apply && backup != "" && evidence.Digest(digest).Valid() && stopped:
		case !preview && !apply && backup != "" && digest == "" && !stopped:
		default:
			return fmt.Errorf("%w: 请先执行 netops history index --dry-run，再使用 --apply --digest HASH --backup 新文件 --writers-stopped", ncli.ErrUsage)
		}
		explicit, _ := c.Flags().GetString("environment")
		_, name, path, err := database(c.Context(), explicit)
		if err != nil {
			return err
		}
		ctx := profiles.WithVersionDialects(c.Context())
		expected := evidence.Digest(digest)
		if !apply {
			plan, err := store.PreviewConfigurationIndex(ctx, path, name)
			if err != nil {
				return err
			}
			if preview {
				return renderIndexPreview(c, plan)
			}
			// Retain the old backup-only command for an already current database.
			if plan.Version != plan.Target {
				return fmt.Errorf("%w: 索引升级需要显式预览，请运行 netops history index --environment %s --dry-run", ncli.ErrUsage, name)
			}
			expected = plan.Digest
		}
		receipt, err := store.ApplyConfigurationIndex(ctx, path, name, backup, expected)
		if err != nil {
			return err
		}
		if machine(c) {
			return ncli.WriteCommandResult(c, input{"environment": name, "backup": receipt, "index_version": store.ConfigurationIndexVersion}, nil)
		}
		_, err = fmt.Fprintf(c.OutOrStdout(), "%s  配置索引 v%d 已校验，已保存私有备份。\n", name, store.ConfigurationIndexVersion)
		return err
	}
	return c
}

func renderIndexPreview(c *cobra.Command, plan store.IndexPreview) error {
	name := plan.Environment
	var err error
	if machine(c) {
		return ncli.WriteCommandResult(c, plan, nil)
	}
	if plan.Version == plan.Target {
		_, err = fmt.Fprintf(c.OutOrStdout(), "%s  配置索引 v%d 已是当前版本，无需升级。\n摘要 %s\n", name, plan.Version, plan.Digest)
		return err
	}
	_, err = fmt.Fprintf(c.OutOrStdout(), "%s  配置索引 v%d → v%d。停止写入和定时任务后运行\nnetops history index --environment %s --apply --digest %s --backup NEW.sqlite --writers-stopped\n", name, plan.Version, plan.Target, name, plan.Digest)
	return err
}

func historyPending() *cobra.Command {
	c := &cobra.Command{Use: "pending", Short: "只读查看归属待核的配置及受保护批次占用", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	ncli.SetResultSchema(c, "netops.history.pending.v1")
	ncli.SetCommandScope(c, "offline_read", "environment")
	var limit, offset int
	c.Flags().IntVar(&limit, "limit", 50, "每页条数（1 至 500）")
	c.Flags().IntVar(&offset, "offset", 0, "跳过的条数")
	c.RunE = func(c *cobra.Command, _ []string) error {
		if limit < 1 || limit > 500 || offset < 0 || offset > 2147483647 {
			return fmt.Errorf("%w: 需要 1 <= --limit <= 500 且 0 <= --offset <= 2147483647", ncli.ErrUsage)
		}
		explicit, _ := c.Flags().GetString("environment")
		_, name, path, err := database(c.Context(), explicit)
		if err != nil {
			return err
		}
		out, err := store.PendingConfigurations(c.Context(), path, name, limit, offset)
		if err != nil {
			return err
		}
		if machine(c) {
			return ncli.WriteCommandResult(c, out, nil)
		}
		w := c.OutOrStdout()
		if _, err = fmt.Fprintf(w, "%s  待核 %d 条，关联保护 %d 批，整批逻辑占用 %d B（不占配置版本名额）\n", name, out.Total, out.Protected, out.Bytes); err != nil {
			return err
		}
		for _, r := range out.Rows {
			if _, err = fmt.Fprintf(w, "%s  设备 %q  批次 %q  中间历史已回收，归属不明  %s → %s\n", r.Observed, r.DeviceKey, r.Collection, r.LeftVersion, r.RightVersion); err != nil {
				return err
			}
		}
		if out.HasMore {
			_, err = fmt.Fprintf(w, "下一页 --offset %d\n", offset+len(out.Rows))
		}
		return err
	}
	return c
}

func historyCompact() *cobra.Command {
	c := &cobra.Command{Use: "compact", Short: "停写后备份、离线压缩并核验数据库", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	ncli.SetResultSchema(c, "netops.history.compact.v1")
	var backup string
	var stopped bool
	c.Flags().StringVar(&backup, "backup", "", "压缩前私有备份的新文件")
	c.Flags().BoolVar(&stopped, "writers-stopped", false, "已停止所有写入和定时任务")
	for _, name := range []string{"writers-stopped", "backup"} {
		ncli.SetFlagContract(c.Flag(name), ncli.FlagContract{Required: true})
	}
	c.RunE = func(c *cobra.Command, _ []string) error {
		if !stopped || backup == "" {
			return fmt.Errorf("%w: 需要 --writers-stopped 和 --backup 新文件", ncli.ErrUsage)
		}
		explicit, _ := c.Flags().GetString("environment")
		_, name, path, err := database(c.Context(), explicit)
		if err != nil {
			return err
		}
		receipt, err := store.CompactHistory(profiles.WithVersionDialects(c.Context()), path, name, backup)
		if err != nil {
			return err
		}
		if machine(c) {
			return ncli.WriteCommandResult(c, input{"environment": name, "backup": receipt, "verified": true}, nil)
		}
		_, err = fmt.Fprintln(c.OutOrStdout(), "数据库已压缩并校验", name)
		return err
	}
	return c
}
