package netops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	settingcli "github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

// Runtime supplies process boundaries. Tests inject sources and the device port.
type Runtime struct {
	delivery *ncli.Delivery
	// Extend installs cross-domain operations in the suite executable.
	Extend func(*cobra.Command)
	// ForegroundCollection is set only by the standalone collect entry point.
	ForegroundCollection bool

	profile             *bootstrap.Environment
	operatorEnvironment *string
	linked              bool // Even unbound linked invocations must omit human-only write controls.
	collectionRoot      string
	quiet               bool
	outputErr           *error
	Home                string
	Environ             map[string]string
	In                  io.Reader
	Out, Err            io.Writer
	Source              inventory.Source
	Dialer              ops.Dialer
	Now                 func() time.Time
}
type options struct {
	reports               *[]inventoryStatus
	environment           string
	offline               bool
	fixed                 *snapshot.Set
	selection             device.Selector
	selectionSnapshot     string
	snapshot              string
	maxAge                time.Duration
	configAge, runtimeAge time.Duration
	automaticAge          bool
	acquire               bool
	collect               bool
	failOn                string
	canonical             string
	kind                  string
	preview               bool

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
func (r Runtime) Run(ctx context.Context, args []string) (exitCode int) {
	r = r.withDefaults()
	ctx = term.WithRequest(ctx)
	delivery := ncli.NewDelivery(r.Out, r.Err)
	output := delivery.Output
	output.SetRequestID(term.RequestID(ctx))
	defer delivery.Finish(&exitCode)
	r.delivery = delivery
	r.Out = output
	root := r.Commands() //nolint:contextcheck // Cobra supplies the invocation context to RunE through ncli.Execute.
	root.SetArgs(args)
	if ncli.MachineOutput(root, args) {
		output.Failure("netops.command.v1", term.Issue{})
	}
	root.SetIn(r.In)
	root.SetOut(r.Out)
	root.SetErr(r.Err)
	cmd, err := ncli.Execute(ctx, root)
	if cmd == nil {
		cmd = root
	}
	if err != nil && cmd == root && !errors.Is(err, ncli.ErrUsage) && strings.HasPrefix(err.Error(), "unknown command") {
		err = errors.Join(ncli.ErrUsage, err)
	}
	// A denial has no result. Preserve the operation that rejected access.
	if errors.Is(err, operator.ErrDenied) && ctx.Err() == nil {
		if cmd.Name() == "change" && cmd.Flags().Changed("verify") {
			ncli.SetResultSchema(cmd, "netops.change.verify.v1")
		}
		ncli.ConfigureFailure(output, cmd, args, term.WithIssue(err, term.Issue{Code: "permission_denied"}))
		_ = term.Printf(r.Err, "netops：access_denied\n")
		return term.ExitError
	}
	classified := classifyConfigError(err)
	// Native operations validate their JSON arguments after Cobra parses the
	// flags. Preserve the field issue and give both paths the same usage exit.
	if errors.Is(err, errMissingInventory) || errors.Is(err, inventory.ErrInvalid) || errors.Is(err, errUsage) || errors.Is(err, operator.ErrArguments) {
		classified = errors.Join(ncli.ErrUsage, err)
	}
	if errors.Is(err, ncli.ErrUsage) && cmd != nil && (cmd.Name() == "backup" || cmd.Name() == "exec") && cmd.Flags().Arg(0) == "run" {
		classified = ncli.WithIssue(classified, "run", "retired_command")
	}
	if errors.Is(err, inventory.ErrCacheCorrupt) {
		classified = term.WithIssue(classified, term.Issue{Code: "inventory_cache_corrupt"})
	}
	ncli.ConfigureFailure(output, cmd, args, classified)
	if ctx.Err() != nil {
		if delivery.WasSent() {
			return term.ExitUndecided
		}
		return ncli.ExitCode(ctx.Err())
	}
	if exit, ok := errors.AsType[interface {
		error
		ExitStatus() int
	}](err); ok {
		return exit.ExitStatus()
	}
	if err != nil {
		message := output.Diagnostic(ncli.ExitCode(classified), safeError(err))
		_ = term.Printf(r.Err, "netops：%s\n", message)
	}
	return ncli.ExitCode(classified)
}

// FieldError can also arrive on its own from a layout accessor. Preserve a
// more specific issue supplied by the command when one is available.
func classifyConfigError(err error) error {
	field, ok := errors.AsType[bootstrap.FieldError](err)
	if !ok {
		return err
	}
	classified := errors.Join(bootstrap.ErrConfig, err)
	if _, labeled := term.IssueOf(err); labeled {
		return classified
	}
	return term.WithIssue(classified, term.Issue{Code: "invalid_config", Field: string(field)})
}

// Commands builds the operator CLI without reading files, credentials or devices.
func (r Runtime) Commands() *cobra.Command {
	root := r.commands()
	if r.operatorEnvironment == nil {
		if group, _, err := root.Find([]string{"settings"}); err == nil {
			r.addLayoutCommands(group)
			r.addControls(root, group)
		}
	}
	if r.Extend != nil {
		r.Extend(root)
	}
	(ncli.Workflows{
		Query:    []string{"inventory", "topology", "locate", "path"},
		Inspect:  []string{"patrol", "access-check", "clock-check", "port-check", "uplink-check", "check", "diagnose", "compare"},
		Collect:  []string{"collect", "exec", "jobs", "schedule"},
		Evidence: []string{"cache", "snapshot", "history", "evidence", "export", "backup"},
		Change:   []string{"change"},
		Settings: []string{"settings", "doctor"},
		Modules:  []string{"swtele", "fabric", "baseline", "wireless", "firemon", "bam"},
		Tools:    []string{"suite", "version", "describe"},
	}).Apply(root)
	ncli.Configure(root)
	return root
}

func (r Runtime) withDefaults() Runtime {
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
	return r
}

var errUsage = errors.New("参数无效，请查看 --help")

type exitError struct{ code int }

func (e *exitError) ExitStatus() int { return e.code }

func (e *exitError) Error() string { return "命令未完成" }
func safeError(err error) string {
	if issue, ok := term.IssueOf(err); ok && issue.Code == "operation_failed" && issue.Reason == "fabric_identity" {
		return "无法建立 Fabric 查询身份。请核对环境和已配置的 GATEWORK_IDENTITY_KEY_FILE 或该环境的默认身份密钥及读取权限"
	}
	if issue, ok := term.IssueOf(err); ok && issue.Code == "operation_failed" && issue.Reason == "sample_active" {
		return "该环境的同模块采样正在运行。请用 netops schedule sample status --id 执行ID --environment 原环境 查看原任务，结束后再启动"
	}
	if issue, ok := errors.AsType[saveIssueError](err); ok {
		return issue.Error()
	}
	if errors.Is(err, errOccupiedRoot) {
		return errOccupiedRoot.Error()
	}
	switch {
	case errors.Is(err, errBackupIdentity):
		return errBackupIdentity.Error()
	case errors.Is(err, errBackupArtifact):
		return errBackupArtifact.Error()
	case errors.Is(err, errMissingInventory):
		return errMissingInventory.Error()
	case errors.Is(err, inventory.ErrCacheCorrupt):
		return "清单缓存损坏。请检查数据目录并显式刷新清单"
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
	if errors.Is(err, ncli.ErrNoData) {
		return err.Error()
	}
	return "操作未完成，请查看逐设备报告和失败代码"
}
func showVersion(c *cobra.Command, _ []string) error {
	ncli.SetResultSchema(c, "netops.version.v1")
	version := ncli.Version()
	if machine, _ := c.Flags().GetBool("json"); machine {
		return ncli.WriteResult(c.OutOrStdout(), "netops.version.v1", map[string]string{"version": version}, nil)
	}
	if c == c.Root() {
		return term.Printf(c.OutOrStdout(), "%s %s\n", c.Name(), version)
	}
	return term.Printf(c.OutOrStdout(), "%s\n", version)
}

func (r Runtime) commands() *cobra.Command {
	base := options{method: "cli", protocol: "scp", policy: "selected", sample: -1, nameMatch: "contains", modelMatch: "contains"}
	root := &cobra.Command{Use: "netops", Short: "网络设备采集、备份、下发与拓扑管理", SilenceErrors: true, SilenceUsage: true, Args: cobra.NoArgs}
	root.Long = "按设备清单采集配置和运行回显，核对备份，审阅并执行脚本或接口描述变更。"
	root.Example = "  netops collect --select 192.0.2.10\n  netops collect --platform cisco_ios --command 'show version'\n  netops inventory list\n  netops change --plan --kind deploy --script ntp.txt"
	// Keep Cobra's built-in Version empty so its early text shortcut
	// cannot bypass format validation. Parse the local flag normally.
	root.Flags().Bool("version", false, "显示版本")
	root.RunE = func(c *cobra.Command, args []string) error {
		if enabled, _ := c.Flags().GetBool("version"); enabled {
			return showVersion(c, args)
		}
		return c.Help()
	}

	root.PersistentFlags().StringVar(&base.environment, "environment", "", "设备环境名称")
	root.PersistentFlags().StringVar(&base.config, "settings", "", "工具运行设置 YAML 文件（默认当前环境的 config/netops.yml）")
	root.PersistentFlags().BoolVar(&base.noSettings, "no-settings", false, "仅跳过可选模块设置，保留环境配置与凭据")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.PersistentFlags().StringVar(&base.envFile, "env-file", "", "私有凭据文件")
	root.PersistentFlags().BoolVar(&base.json, "json", false, "输出 JSON")
	root.PersistentFlags().BoolVar(&base.quiet, "quiet", false, "隐藏进度")
	root.AddCommand(&cobra.Command{Use: "version", Short: "显示程序版本", Args: cobra.NoArgs, RunE: showVersion})
	root.AddCommand(r.settingsCommand(&base), r.collectCommand(&base), r.changeCommand(&base))
	resolve := func(cmd *cobra.Command) (cachecmd.Scope, error) {
		s, _, err := r.load(cmd.Context(), base)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if s.profile == nil {
			return cachecmd.Scope{}, fmt.Errorf("%w: 请用 --environment 指定设备环境", ncli.ErrUsage)
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *s.profile, sel, nil)
	}
	cache := cachecmd.Command(resolve)
	status, _, _ := cache.Find([]string{"status"})
	cache.RemoveCommand(status)
	cache.AddCommand(r.cacheStatus(&base))
	cache.PersistentFlags().StringArray("select", nil, "选择设备，可重复")
	root.AddCommand(cache, cachecmd.Snapshots(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		// A snapshot ID identifies an entire immutable manifest. A scoped
		// inventory cannot safely project its membership or even list IDs.
		if allow := operator.DeviceAuthorization(cmd.Context()); allow != nil && !allow("netops", device.Device{}) {
			return cachecmd.Scope{}, operator.ErrDenied
		}
		return resolve(cmd)
	}))
	for _, group := range []string{"backup", "inventory", "exec", "topology"} {
		root.AddCommand(r.operationGroup(group, &base))
	}

	return root
}

func (r Runtime) operationGroup(group string, base *options) *cobra.Command {
	g := &cobra.Command{Use: group, Short: groupDescription(group)}
	actions := map[string][]string{"backup": {"plan", "save", "tftp", "remote", "export", "diff"}, "inventory": {"list"}, "exec": {"plan"}, "topology": {"discover"}}[group]
	for _, action := range actions {
		o := *base
		c := &cobra.Command{Use: action, Short: groupDescription(group) + "：" + action, Args: cobra.NoArgs}
		c.RunE = func(c *cobra.Command, args []string) error {
			selected := o.withGlobals(base)
			if c.Flags().Changed("parallel") && (selected.parallel < 1 || selected.parallel > 500) {
				return ncli.WithIssue(ncli.ErrUsage, "parallel", "invalid_value")
			}
			if c.Flags().Lookup("select") != nil {
				sel, err := ncli.DeviceSelector(c)
				if err != nil {
					return err
				}
				selected.selection = sel
			}
			selected.canonical = readID(c, strings.ReplaceAll(c.CommandPath(), " ", "."))
			ncli.SetResultSchema(c, selected.canonical+".v1")
			if group == "backup" && (action == "save" || selected.save) {
				return ncli.WithIssue(fmt.Errorf("%w: 请改用 change --plan --kind save --snapshot SNAPSHOT_ID，备份仅读取设备", ncli.ErrUsage), "save", "use_change_plan_kind_save")
			}
			if err := ncli.ValidateCollection(selected.collect, selected.maxAge); err != nil {
				return err
			}
			selected.acquire = selected.acquire || selected.collect
			if group == "backup" && (action == "tftp" || o.method == "tftp") && !c.Flags().Changed("success-policy") {
				selected.policy = "verified"
			}
			r.Out = c.OutOrStdout()
			return r.execute(c.Context(), group, action, selected, args)
		}
		bindAction(c, &o, group, action)
		c.Hidden = group == "backup" && action == "save"
		g.AddCommand(c)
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
	switch group {
	case "topology":
		bindTopologyEvidence(c, o)
	case "inventory":
		bindReadMode(c, o)
	}
}

func readID(c *cobra.Command, id string) string {
	if live, _ := c.Flags().GetBool("live"); live {
		return id + ".live"
	}
	if collect, _ := c.Flags().GetBool("collect"); collect {
		return id + ".collect"
	}
	return id
}

func bindReadMode(c *cobra.Command, o *options) {
	c.Flags().BoolVar(&o.acquire, "live", false, "联机读取")
	c.Flags().BoolVar(&o.offline, "offline", false, "仅读取本地证据")
	c.MarkFlagsMutuallyExclusive("live", "offline")
}

func bindTopologyEvidence(c *cobra.Command, o *options) {
	bindReadMode(c, o)
	ncli.CollectionFlags(c.Flags(), &o.collect, &o.maxAge)
	c.Flags().StringVar(&o.snapshot, "snapshot", "", "固定运行态快照 ID")
	c.MarkFlagsMutuallyExclusive("snapshot", "live", "collect")
	c.MarkFlagsMutuallyExclusive("offline", "collect")
	c.MarkFlagsMutuallyExclusive("live", "max-age")
}

func (o options) withGlobals(base *options) options {
	o.config, o.envFile, o.noSettings = base.config, base.envFile, base.noSettings
	o.environment = base.environment
	o.json, o.quiet = base.json, base.quiet
	return o
}

func resolveCollection(o *options, c *cobra.Command, managed bool) error {
	var err error
	o.kind, err = ncli.CollectionKind(c)
	if err != nil {
		return err
	}
	if c.Flags().Changed("dimension") {
		values, _ := c.Flags().GetStringArray("dimension")
		if len(values) != 1 {
			return ncli.WithIssue(ncli.ErrUsage, "dimension", "invalid_value")
		}
		switch values[0] {
		case "configuration":
			o.kind = "running-config"
		case "commands":
			o.kind = "runtime"
		default:
			return ncli.WithIssue(ncli.ErrUsage, "dimension", "unsupported")
		}
	}
	if managed {
		if c.Flags().Changed("sample") {
			return ncli.WithIssue(ncli.ErrUsage, "sample", "retired")
		}
		selectSet := c.Flags().Changed("select")
		if o.all && selectSet || !o.preview && !o.all && !selectSet {
			return ncli.WithIssue(ncli.ErrUsage, "select", "choose_all_or_select")
		}
	}
	hasCommands := c.Flags().Changed("command") || c.Flags().Changed("commands-file")
	if hasCommands && o.kind == "running-config" || !hasCommands && (o.kind == "runtime" || o.kind == "both") {
		return ncli.WithIssue(ncli.ErrUsage, "command", "kind_requires_matching_commands")
	}
	if o.kind == "" {
		o.kind = "running-config"
		if hasCommands {
			o.kind = "runtime"
		}
	}
	if err := ncli.ValidateCollection(true, o.maxAge); err != nil {
		return err
	}
	return nil
}

// collectCommand uses the same read-only workflows and reports as backup run
// and exec run. An explicit command always goes through the driver's admission.
func (r Runtime) collectCommand(base *options) *cobra.Command {
	o := *base
	cmd := &cobra.Command{
		Use: "collect", Short: "采集设备配置，或采集指定只读命令的运行态回显", Args: cobra.NoArgs,
		Example: "  netops collect --select site=hq\n  netops collect --select 192.0.2.10 --command 'show version'",
		RunE: func(c *cobra.Command, args []string) error {
			sel, err := ncli.DeviceSelector(c)
			if err != nil {
				return err
			}
			o.selection = sel
			o.canonical = "netops.collect"
			o.automaticAge = !c.Flags().Changed("max-age") && operator.DeviceAuthorization(c.Context()) == nil
			if err = resolveCollection(&o, c, r.env().Managed()); err != nil {
				return err
			}
			group := "backup"
			if o.kind != "running-config" {
				group = "exec"
			}
			r.Out = c.OutOrStdout()
			return r.execute(c.Context(), group, "run", o.withGlobals(base), args)
		},
	}
	bindOptions(cmd, &o, "collect")
	ncli.KindFlag(cmd)
	cmd.Flags().StringArray("dimension", nil, "按 configuration 或 commands 选择采集维度")
	ncli.SetChoices(cmd.Flags().Lookup("dimension"), "configuration", "commands")
	cmd.Flags().BoolVar(&o.preview, "dry-run", false, "使用本地清单预览目标、并发和执行范围")
	ncli.SetPreviewSchema(cmd, "netops.collect.preview.v1")
	cmd.Flags().Lookup("all").Usage = "显式选择清单中的全部设备，与 --select 互斥"
	_ = cmd.Flags().MarkHidden("sample")
	ncli.CollectionFlags(cmd.Flags(), nil, &o.maxAge)
	cmd.Flags().BoolVar(&o.details, "details", false, "显示逐设备结果与批次报告路径")
	return cmd
}

func groupDescription(s string) string {
	return map[string]string{"backup": "配置备份与比对", "inventory": "设备清单", "exec": "只读命令采集", "deploy": "设备 CLI 脚本下发", "topology": "邻居发现与描述审计"}[s]
}
func bindOptions(c *cobra.Command, o *options, group string) {
	f := c.Flags()
	if group == "backup" && c.Name() != "plan" {
		f.BoolVar(&o.yes, "yes", false, "旧版参数")
		_ = f.MarkHidden("yes")
	}
	f.BoolVar(&o.all, "all", false, "取消抽样限制")
	f.IntVarP(&o.parallel, "parallel", "p", 0, "并发数量（1–500）")
	f.IntVar(&o.sample, "sample", -1, "每平台抽样；0 不限制")
	if group != "deploy" {
		f.StringVar(&o.directory, "collection-dir", "", "旧版参数，新版使用 data/collections/netops")
	}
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
	if group == "backup" || group == "collect" || group == "deploy" {
		f.StringVar(&o.policy, "success-policy", "selected", "strict 或 selected，TFTP 亦支持 verified")
	}
	if group == "backup" {
		f.StringVar(&o.method, "method", "cli", "cli、tftp 或 remote")
		f.BoolVar(&o.save, "save", false, "已停用，请改用 change --plan --kind save")
		_ = f.MarkHidden("save")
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
}

func (r Runtime) settingsCommand(base *options) *cobra.Command {
	group := settingcli.DocumentCommand(r.env(), func(ctx context.Context, doc bootstrap.SettingsFile) error {
		// Import installs this file as the suite document. Its own declarations
		// must be valid even if an active profile has the same name.
		var candidate settings
		if bootstrap.DecodeYAML(doc.Body, &candidate) != nil {
			return bootstrap.ErrConfig
		}
		if len(candidate.Environments) > 0 {
			_, err := r.validateDeclarations(ctx, doc)
			return err
		}
		s, _, err := r.loadDocument(ctx, *base, doc)
		if err != nil {
			return err
		}
		if r.env().Managed() && s.Inventory == "" && s.Netdisco.URL == "" {
			return nil
		}
		return r.validateSource(ctx, s)
	})
	validate, _, _ := group.Find([]string{"validate"})
	validate.Flags().Bool("all-environments", false, "离线校验该文件中声明的全部环境和设备清单")
	validator := settingsValidator{runtime: r, base: base}
	validate.RunE = validator.run
	show, _, _ := group.Find([]string{"show"})
	show.Short = "显示设置来源和实际生效的公开设置"
	show.RunE = validator.show
	defaultCmd := &cobra.Command{Use: "defaults", Short: "显示内置设置", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if preview, _ := c.Flags().GetBool("templates"); preview {
			env := r.env()
			files := starterPreview(cmp.Or(base.environment, env.EnvironmentName(nil)))
			if json, _ := c.Flags().GetBool("json"); json {
				return ncli.WriteCommandResult(c, map[string]any{"templates": files}, nil)
			}
			return term.Printf(c.OutOrStdout(), "%s", templateText(files))
		}
		return r.printSettings(c, defaults(r.env()), bootstrap.SettingsFile{})
	}}
	defaultCmd.Flags().Bool("templates", false, "预览起步文件及可选项的注释，不读取现有凭据")
	initCmd := &cobra.Command{Use: "init", Short: "创建带注释的项目、环境、模块、清单和凭据模板，保留已有文件",
		Example: "  netops settings defaults --templates\n  netops settings init --environment prd --module baseline\n  netops settings validate --all-environments", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
			path, name, err := r.initSettings(c, base.environment)
			if err != nil {
				return err
			}
			json, _ := c.Flags().GetBool("json")
			if json {
				return ncli.WriteCommandResult(c, map[string]string{"path": path}, nil)
			}
			if name == "" {
				return term.Printf(c.OutOrStdout(), "配置文件：%s\n", path)
			}
			return term.Printf(c.OutOrStdout(), `配置文件：%s
环境目录：environments/%s/（已有文件保留）
请先核对 config/inventory.yml、可信主机和 secrets/devices.env，再运行 netops settings validate --all-environments。
可用 netops settings defaults --templates 查看全部起步示例。
`, path, name)
		}}
	initCmd.Flags().Bool("interactive", false, "在终端选择环境和模块，确认后创建")
	initCmd.Flags().StringArray("module", nil, "补建指定模块设置，可重复")
	var names []string
	for _, spec := range modules() {
		names = append(names, spec.Name)
	}
	ncli.SetChoices(initCmd.Flags().Lookup("module"), names...)
	group.AddCommand(defaultCmd, initCmd)
	return group
}

func (r Runtime) publicSettings(s settings, doc bootstrap.SettingsFile) settingsResult {
	// Publish the same read defaults used by collect. Leave the mutation
	// and transfer settings held by the runtime untouched.
	var collection *bootstrap.ResolvedCollection
	if r.env().Managed() {
		policy, _ := s.profile.ResolveCollection("netops", 0)
		collection = &policy
		s.Parallel, s.Timeout, s.SSH.LoginTimeout = policy.Parallel, policy.DeviceTimeout, policy.LoginTimeout
	}
	if e := r.env(); e.Managed() && s.SSH.KnownHosts == "" {
		// settings defaults describes paths without opening the files.
		s.SSH.KnownHosts = e.Paths("").KnownHosts()
	}
	locations := settingcli.DescribeResolved(r.env(), doc, s.profile, s.Inventory)
	if r.operatorEnvironment != nil {
		// The suite settings document contains profiles for every deployment.
		// Expose only the effective settings and locations of this endpoint.
		s.Environments = nil
		s.Environment = r.Environ["GATEWORK_ENVIRONMENT"]
		if locations.Environment == "" {
			locations.Environment, locations.EnvironmentSource = s.Environment, "endpoint"
			locations.ToolDir = r.env().ToolDir(s.Environment)
			if !r.env().Managed() {
				locations.Database = filepath.Join(locations.DataRoot, s.Environment+".sqlite")
			}
		}
	}
	if s.profile == nil && s.Inventory != "" && r.Environ["NETOPS_INVENTORY"] != "" {
		locations.InventorySource = "NETOPS_INVENTORY"
	}
	return settingsResult{Locations: locations, Collection: collection, Settings: s, PathSources: s.sources}
}

func (r Runtime) printSettings(c *cobra.Command, s settings, doc bootstrap.SettingsFile) error {
	result := r.publicSettings(s, doc)
	asJSON, _ := c.Flags().GetBool("json")
	if asJSON {
		return ncli.WriteCommandResult(c, result, nil)
	}
	body, err := yaml.Marshal(result.Settings)
	if err != nil {
		return err
	}
	if err = result.WriteText(c.OutOrStdout()); err != nil {
		return err
	}
	_, err = c.OutOrStdout().Write(body)
	return err
}
