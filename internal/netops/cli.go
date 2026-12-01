package netops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	settingcli "github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/term"
)

// Runtime supplies process boundaries. Tests inject sources and the device port.
type Runtime struct {
	collectionRoot string
	quiet          bool
	outputErr      *error
	Home           string
	Environ        map[string]string
	In             io.Reader
	Out, Err       io.Writer
	Source         inventory.Source
	Dialer         ops.Dialer
	Now            func() time.Time
}
type options struct {
	selection         device.Selector
	selectionSnapshot string
	snapshot          string
	maxAge            time.Duration
	acquire           bool
	failOn            string
	canonical         string

	noSettings                                                                                                             bool
	details                                                                                                                bool
	config, envFile, directory, inventory, method, protocol, server, root, remotePath, remoteUser                          string
	script, commandsFile, batch, from, to, output, policy                                                                  string
	scripts, commands, hosts, excludeHosts, names, excludeNames, models, excludeModels, vendors, excludeVendors, platforms []string
	nameMatch, modelMatch, description                                                                                     string
	parallel, sample, stopAfter                                                                                            int
	json, quiet, all, save, backup, yes, fullNames, lowercase                                                              bool
}

// Run executes a fresh command tree, returning a netops exit code.
func (r Runtime) Run(ctx context.Context, args []string) int {
	if r.Home == "" {
		r.Home, _ = os.UserHomeDir()
	}
	if r.Environ == nil {
		r.Environ = bootstrap.Environ(os.Environ())
	}
	if r.In == nil {
		r.In = os.Stdin
	}
	if r.Out == nil {
		r.Out = os.Stdout
	}
	if r.Err == nil {
		r.Err = os.Stderr
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	output := ncli.CheckedWriter(r.Out)
	r.Out = output
	root := r.commands(ctx)
	ncli.Configure(root)
	root.SetArgs(args)
	root.SetIn(r.In)
	root.SetOut(r.Out)
	root.SetErr(r.Err)
	err := root.ExecuteContext(ctx)
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return term.ExitInterrupted
	}
	if output.Err() != nil {
		_ = term.Printf(r.Err, "netops：无法写入输出：%v\n", output.Err())
		return term.ExitError
	}
	if err == nil {
		return term.ExitOK
	}
	if exit, ok := errors.AsType[*exitError](err); ok {
		return exit.code
	}
	_ = term.Printf(r.Err, "netops：%s\n", safeError(err))
	if errors.Is(err, bootstrap.ErrConfig) || errors.Is(err, errMissingInventory) || errors.Is(err, inventory.ErrInvalid) || errors.Is(err, errUsage) || errors.Is(err, ncli.ErrUsage) || strings.Contains(err.Error(), "unknown command") || strings.Contains(err.Error(), "arg(s)") {
		return term.ExitUsage
	}
	return term.ExitError
}

var errUsage = errors.New("参数无效，请查看 --help")

type exitError struct{ code int }

func (e *exitError) Error() string { return "命令未完成" }
func safeError(err error) string {
	switch {
	case errors.Is(err, errBackupIdentity):
		return errBackupIdentity.Error()
	case errors.Is(err, errBackupArtifact):
		return errBackupArtifact.Error()
	case errors.Is(err, errCollectionConflict):
		return errCollectionConflict.Error()
	case errors.Is(err, errMissingInventory):
		return errMissingInventory.Error()
	case errors.Is(err, inventory.ErrCacheEmpty):
		return "没有可用的清单缓存。请检查 Netdisco 配置并刷新清单缓存"
	case errors.Is(err, inventory.ErrInvalid):
		return "设备清单配置无效。请检查静态清单格式，或 Netdisco 地址、连接参数和凭据"
	case errors.Is(err, inventory.ErrSource):
		return "无法读取 Netdisco 清单。请检查服务可达性、证书和凭据"
	}
	if errors.Is(err, bootstrap.ErrConfig) {
		return "配置无效，请检查字段、类型、路径和凭据文件权限"
	}
	if errors.Is(err, errUsage) || errors.Is(err, ncli.ErrUsage) {
		if errors.Is(err, ncli.ErrUsage) {
			return err.Error()
		}
		return errUsage.Error()
	}
	return "操作未完成；请查看逐设备报告和失败代码"
}
func (r Runtime) commands(ctx context.Context) *cobra.Command {
	base := options{method: "cli", protocol: "scp", policy: "selected", sample: -1, nameMatch: "contains", modelMatch: "contains"}
	root := &cobra.Command{Use: "netops", Short: "网络设备采集、备份、下发与拓扑管理", SilenceErrors: true, SilenceUsage: true, Args: cobra.NoArgs}
	root.Long = "配置归档和运行态快照默认保存在 ~/.local/share/gatework/netops/latest 下的 configs 与 runtime。GATEWORK_COLLECTIONS_DIR 可更改采集根目录。批次审计报告默认写入 ~/.local/share/gatework/netops/runs。"
	root.Example = "  netops collect --select 192.0.2.10\n  netops collect --platform cisco_ios --command 'show version'\n  netops inventory list"
	root.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }

	root.PersistentFlags().StringVar(&base.config, "config", "", "配置文件")
	root.PersistentFlags().StringVar(&base.config, "settings", "", "工具运行设置 YAML 文件（默认 ~/.gatework/netops.yml）")
	root.PersistentFlags().BoolVar(&base.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	root.MarkFlagsMutuallyExclusive("config", "no-settings")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.PersistentFlags().StringVar(&base.envFile, "env-file", "", "私有凭据文件")
	root.PersistentFlags().BoolVar(&base.json, "json", false, "输出 JSON")
	root.PersistentFlags().BoolVar(&base.quiet, "quiet", false, "隐藏进度")
	root.Version = ncli.Version()
	root.AddGroup(&cobra.Group{ID: "collect", Title: "采集与数据"}, &cobra.Group{ID: "changes", Title: "拓扑与变更"}, &cobra.Group{ID: "settings", Title: "设置与工具"})
	root.SetHelpCommandGroupID("settings")
	root.AddCommand(&cobra.Command{Use: "version", GroupID: "settings", Short: "显示版本", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		_, err := fmt.Fprintln(c.OutOrStdout(), "netops", root.Version)
		return err
	}})
	settingsCmd := settingcli.Command(r.env(), func(body []byte) error {
		s := defaults(r.env())
		if err := bootstrap.DecodeYAML(body, &s); err != nil {
			return err
		}
		return s.validate()
	})
	settingsCmd.GroupID = "settings"
	root.AddCommand(settingsCmd, r.collectCommand(ctx, &base), r.collectionStatus(ctx, &base))
	configuration := &cobra.Command{Use: "config", GroupID: "settings", Short: "默认配置、初始化、有效配置与检查"}
	for _, action := range []string{"defaults", "init", "show", "check"} {
		c := &cobra.Command{Use: action, Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
			return r.configuration(ctx, action, base)
		}}
		configuration.AddCommand(c)
	}
	root.AddCommand(configuration)
	for _, group := range []string{"backup", "inventory", "exec", "deploy", "topology"} {
		root.AddCommand(r.operationGroup(ctx, group, &base))
	}
	return root
}

func (r Runtime) operationGroup(ctx context.Context, group string, base *options) *cobra.Command {
	g := &cobra.Command{Use: group, GroupID: "collect", Short: groupDescription(group)}
	if group == "deploy" || group == "topology" {
		g.GroupID = "changes"
	}
	actions := map[string][]string{"backup": {"plan", "save", "tftp", "remote", "export", "diff"}, "inventory": {"list"}, "exec": {"plan"}, "deploy": {"plan", "apply"}, "topology": {"discover", "plan", "apply"}}[group]
	for _, action := range actions {
		o := *base
		c := &cobra.Command{Use: action, Short: groupDescription(group) + "：" + action, Args: cobra.NoArgs}
		c.RunE = func(c *cobra.Command, args []string) error {
			selected := o.withGlobals(base)
			if c.Flags().Lookup("select") != nil {
				sel, err := ncli.DeviceSelector(c)
				if err != nil {
					return err
				}
				selected.selection = sel
			}
			selected.canonical = strings.ReplaceAll(c.CommandPath(), " ", ".")
			if group == "backup" && action == "save" {
				selected.save = true
			}
			if selected.acquire && selected.snapshot != "" {
				return fmt.Errorf("%w: --snapshot 与 --collect 不能一起使用", ncli.ErrUsage)
			}
			if err := ncli.ValidateCollection(selected.acquire, selected.maxAge); err != nil {
				return err
			}
			if group == "backup" && (action == "tftp" || o.method == "tftp") && !c.Flags().Changed("success-policy") {
				selected.policy = "verified"
			}
			return r.execute(ctx, group, action, selected, args)
		}
		bindAction(c, &o, group, action)
		g.AddCommand(c)
	}
	switch group {
	case "backup":
		g.AddCommand(ncli.RetiredCommand("run", "netops collect（设备端归档使用 netops backup tftp 或 remote）"))
	case "exec":
		g.AddCommand(ncli.RetiredCommand("run", "netops collect --command CMD"))
	case "deploy":
		g.AddCommand(ncli.RetiredCommand("run", "netops deploy apply"))
	}
	return g
}

func bindAction(c *cobra.Command, o *options, group, action string) {
	f := c.Flags()
	if action == "export" || action == "diff" {
		c.Use += " <设备IP>"
		c.Args = cobra.ExactArgs(1)
		if action == "export" {
			f.StringVar(&o.batch, "batch", "", "备份批次目录")
			f.StringVar(&o.output, "output", "", "导出文件")
		} else {
			f.StringVar(&o.from, "from", "", "较早批次目录")
			f.StringVar(&o.to, "to", "", "较新批次目录")
			f.StringVar(&o.failOn, "fail-on", "", "检测到变化时返回 3（changed）")
		}
		return
	}
	bindOptions(c, o, group)
	if group == "inventory" {
		f.BoolVar(&o.acquire, "collect", false, "从清单数据源重新采集设备清单")
	}
	if group == "topology" && action != "apply" {
		ncli.CollectionFlags(f, &o.acquire, &o.maxAge)
		f.StringVar(&o.snapshot, "snapshot", "", "从指定运行态快照读取")
	}
}

func (o options) withGlobals(base *options) options {
	o.config, o.envFile, o.noSettings = base.config, base.envFile, base.noSettings
	o.json, o.quiet = base.json, base.quiet
	return o
}

// collectCommand uses the same read-only workflows and reports as backup run
// and exec run. An explicit command always goes through the driver's admission.
func (r Runtime) collectCommand(ctx context.Context, base *options) *cobra.Command {
	o := *base
	cmd := &cobra.Command{
		Use: "collect", GroupID: "collect", Short: "采集设备配置，或采集指定只读命令的运行态回显", Args: cobra.NoArgs,
		Example: "  netops collect --select site=hq\n  netops collect --select 192.0.2.10 --command 'show version'",
		RunE: func(c *cobra.Command, args []string) error {
			sel, err := ncli.DeviceSelector(c)
			if err != nil {
				return err
			}
			o.selection = sel
			o.canonical = "netops.collect"
			if err := ncli.ValidateCollection(true, o.maxAge); err != nil {
				return err
			}
			group := "backup"
			if c.Flags().Changed("command") || c.Flags().Changed("commands-file") {
				group = "exec"
			}
			return r.execute(ctx, group, "run", o.withGlobals(base), args)
		},
	}
	bindOptions(cmd, &o, "collect")
	ncli.CollectionFlags(cmd.Flags(), nil, &o.maxAge)
	cmd.Flags().BoolVar(&o.details, "details", false, "显示逐设备结果与批次报告路径")
	return cmd
}

func groupDescription(s string) string {
	return map[string]string{"backup": "配置备份与比对", "inventory": "设备清单", "exec": "只读命令采集", "deploy": "设备 CLI 脚本下发", "topology": "邻居发现与描述审计"}[s]
}
func bindOptions(c *cobra.Command, o *options, group string) {
	f := c.Flags()
	if group != "collect" {
		f.BoolVar(&o.yes, "yes", false, "明确确认设备变更")
	}
	f.BoolVar(&o.all, "all", false, "取消抽样限制")
	f.IntVarP(&o.parallel, "parallel", "p", 0, "并发数量（1–500）")
	f.IntVar(&o.sample, "sample", -1, "每平台抽样；0 不限制")
	f.StringVar(&o.directory, "collection-dir", "", "采集根目录（含 latest 和 runs，默认 ~/.local/share/gatework/netops）")
	f.StringVar(&o.inventory, "inventory", "", "静态清单文件")
	f.StringSliceVar(&o.hosts, "hosts", nil, "设备 IP、CIDR 或范围")
	f.StringSliceVar(&o.excludeHosts, "exclude-hosts", nil, "排除地址范围")
	f.StringArrayVar(&o.names, "name", nil, "设备名称条件")
	f.StringArrayVar(&o.excludeNames, "exclude-name", nil, "排除名称")
	f.StringVar(&o.nameMatch, "name-match", "contains", "contains、prefix 或 glob")
	f.StringArrayVar(&o.models, "model", nil, "设备型号条件")
	f.StringArrayVar(&o.excludeModels, "exclude-model", nil, "排除型号")
	f.StringVar(&o.modelMatch, "model-match", "contains", "contains、prefix 或 glob")
	f.StringArrayVar(&o.vendors, "vendor", nil, "厂商")
	f.StringArrayVar(&o.excludeVendors, "exclude-vendor", nil, "排除厂商")
	f.StringArrayVar(&o.platforms, "platform", nil, "平台键")
	f.StringArray("select", nil, "包含匹配的设备，可重复")
	f.StringVar(&o.policy, "success-policy", "selected", "strict、selected 或 verified")
	if group == "backup" {
		f.StringVar(&o.method, "method", "cli", "cli、tftp 或 remote")
		f.BoolVar(&o.save, "save", false, "采集前保存配置")
		f.StringVar(&o.server, "server", "", "上传服务器")
		f.StringVar(&o.root, "verification-root", "", "本地或 SSH 归档根目录")
		f.StringVar(&o.protocol, "remote-protocol", "scp", "scp 或 ftp")
		f.StringVar(&o.remotePath, "remote-path", "backups", "远程文件目录")
		f.StringVar(&o.remoteUser, "remote-username", "", "远程用户名")
	}
	if group == "exec" || group == "collect" {
		f.StringArrayVar(&o.commands, "command", nil, "只读命令，可重复")
		f.StringVar(&o.commandsFile, "commands-file", "", "每行一条只读命令的文件")
	}
	if group == "deploy" {
		f.StringVar(&o.script, "script", "", "通用脚本文件")
		f.StringArrayVar(&o.scripts, "script-for", nil, "平台=脚本文件")
		f.BoolVar(&o.save, "save", false, "命令接受后保存")
		f.BoolVar(&o.backup, "backup", false, "下发后备份")
		f.IntVar(&o.stopAfter, "stop-after-failures", 0, "达到失败数量后停止启动设备")
	}
	if group == "topology" {
		f.StringVar(&o.description, "description-format", "", "netops 描述模板")
		f.BoolVar(&o.fullNames, "full-port-names", false, "保留完整端口名")
		f.BoolVar(&o.lowercase, "lowercase-ports", false, "小写端口名")
	}
}
func (r Runtime) configuration(ctx context.Context, action string, o options) error {
	if action == "init" {
		p, err := initialize(ctx, r.env())
		if err != nil {
			return err
		}
		if o.json {
			return term.WriteJSON(r.Out, term.Document{Schema: "netops.config." + action + ".v1", Generated: r.Now().UTC(), Result: map[string]string{"path": p}})
		}
		return term.Printf(r.Out, "配置文件：%s\n", p)
	}
	s := defaults(r.env())
	path := ""
	var err error
	var credentials map[string]string
	if action != "defaults" {
		s, credentials, path, err = r.load(ctx, o)
		if err != nil {
			return err
		}
	}
	if action == "check" {
		if _, err := r.source(ctx, s, credentials, options{}); err != nil {
			return err
		}
		if o.json {
			return term.WriteJSON(r.Out, term.Document{Schema: "netops.config." + action + ".v1", Generated: r.Now().UTC(), Result: map[string]any{"path": path, "valid": true}})
		}
		return term.Printf(r.Out, "配置检查通过（未验证远程访问）\n")
	}
	if o.json {
		return term.WriteJSON(r.Out, term.Document{Schema: "netops.config." + action + ".v1", Generated: r.Now().UTC(), Result: struct {
			Path     string   `json:"path,omitempty"`
			Settings settings `json:"settings"`
		}{path, s}})
	}
	body, err := yaml.Marshal(s)
	if err != nil {
		return err
	}
	_, err = r.Out.Write(body)
	return err
}
