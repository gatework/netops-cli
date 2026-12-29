package netops

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	xterm "golang.org/x/term"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	settingcli "github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

var errOccupiedRoot = errors.New("旧配置或未知目录，先运行 netops settings migrate --from-config DIR --dry-run 并单独归档原目录")

// initializeLayout refuses to adopt nonempty directories. Creating the marker
// first makes an interrupted installation resumable without replacing a file.
func initializeLayout(ctx context.Context, e bootstrap.Env, selected ...string) (string, error) {
	l, err := bootstrap.ResolveLayout(e)
	if err != nil {
		return "", err
	}
	name := e.EnvironmentName(nil)
	p, err := l.Environment(name)
	if err != nil {
		return "", err
	}
	if err = bootstrap.CheckManagedPath(l.Root(), l.ConfigFile()); err != nil {
		return "", err
	}
	_, err = os.Lstat(l.ConfigFile())
	if errors.Is(err, fs.ErrNotExist) {
		entries, readErr := os.ReadDir(l.Root())
		if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
			return "", readErr
		}
		if len(entries) != 0 {
			return "", term.WithIssue(errors.Join(bootstrap.ErrConfig, errOccupiedRoot), term.Issue{Code: "invalid_config", Field: "GATEWORK_HOME", Reason: "migration_required"})
		}
		if info, statErr := os.Stat(l.Root()); statErr == nil && info.Mode().Perm()&0077 != 0 {
			return "", bootstrap.FieldError("GATEWORK_HOME")
		}
		if err = disk.PrepareDir(l.Root()); err != nil {
			return "", err
		}
		// A valid name such as "null" must remain a YAML string.
		body := starterRoot(name)
		if err = settingcli.InstallCopy(ctx, l.ConfigFile(), []byte(body), false, false); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if _, err = l.Read(ctx); err != nil {
		return "", err
	}
	if err = l.CheckEnvironment(name); err != nil {
		return "", err
	}
	for _, f := range starterFiles(selected) {
		dest := filepath.Join(p.Dir, f.name)
		if err = bootstrap.CheckManagedPath(l.Root(), dest); err != nil {
			return "", err
		}
		if err = settingcli.InstallCopy(ctx, dest, []byte(f.body), false, false); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return l.ConfigFile(), nil
}

type locationsReport struct {
	Version     int                  `json:"layout_version"`
	Root        string               `json:"root"`
	Environment string               `json:"environment"`
	Initialized bool                 `json:"initialized"`
	Paths       []bootstrap.Location `json:"paths"`
}

func locations(ctx context.Context, e bootstrap.Env, module, purpose string) (locationsReport, error) {
	l, err := bootstrap.ResolveLayout(e)
	name := e.EnvironmentName(nil)
	if err != nil {
		return locationsReport{}, err
	}
	_, readErr := l.Read(ctx)
	if readErr == nil && e.Environ["GATEWORK_ENVIRONMENT"] != "" {
		names, err := l.Environments()
		if err != nil {
			return locationsReport{}, err
		}
		if !slices.Contains(names, name) {
			return locationsReport{}, bootstrap.FieldError("environment")
		}
	}
	paths, err := l.Locations(name, modules())
	if err != nil {
		return locationsReport{}, err
	}
	out := locationsReport{bootstrap.LayoutVersion, l.Root(), name, readErr == nil, paths}
	out.Paths = slices.DeleteFunc(out.Paths, func(row bootstrap.Location) bool {
		return module != "" && row.Module != module || purpose != "" && string(row.Purpose) != purpose
	})
	if len(out.Paths) == 0 {
		return out, fmt.Errorf("%w: 未知模块或该模块未使用指定用途", ncli.ErrUsage)
	}
	return out, ctx.Err()
}

func (r Runtime) addLayoutCommands(group *cobra.Command) {
	group.AddCommand(r.pathsCommand(), r.doctorCommand(), r.migrationCommand())
}

func (r Runtime) pathsCommand() *cobra.Command {
	var module, purpose string
	var transfer bool
	paths := &cobra.Command{Use: "paths", Short: "按用途或模块查看托管路径", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		report, err := locations(c.Context(), r.env(), module, purpose)
		if err != nil {
			return err
		}
		if transfer {
			if err = transferPaths(c.Context(), r.env(), &report, module, purpose); err != nil {
				return err
			}
		}
		if machine, _ := c.Flags().GetBool("json"); machine {
			return ncli.WriteCommandResult(c, report, nil)
		}
		out := c.OutOrStdout()
		if err = term.Printf(out, "根目录 %s\n环境 %s   布局 v%d   已初始化 %t\n", term.SingleLine(report.Root), report.Environment, report.Version, report.Initialized); err != nil {
			return err
		}
		for _, item := range report.Paths {
			if err = term.Printf(out, "%-15s %-10s %s\n", item.Purpose, item.Module, term.SingleLine(item.Path)); err != nil {
				return err
			}
		}
		return nil
	}}
	paths.Flags().BoolVar(&transfer, "transfer", false, "列出本环境搬迁候选，包含配置与工件，排除凭据、服务授权、录像、租约、缓存、日志和临时文件")
	paths.Flags().StringVar(&module, "module", "", "业务模块名称或 shared")
	paths.Flags().StringVar(&purpose, "purpose", "", "按用途筛选，例如 changes、collections 或 logs")
	return paths
}

func (r Runtime) doctorCommand() *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "离线检查布局、目录权限和配置引用", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		report, err := doctorReport(c.Context(), r.layoutCheck().env())
		if err != nil {
			return err
		}
		if machine, _ := c.Flags().GetBool("json"); machine {
			return ncli.WriteCommandResult(c, report, nil)
		}
		return term.Printf(c.OutOrStdout(), "布局 v%d，环境 %s，检查通过\n", report.Version, report.Environment)
	}}
}

// A layout check validates the files as installed. A process override or an
// injected source must not hide a broken file during a move to another host.
func (r Runtime) layoutCheck() Runtime {
	r.Environ = map[string]string{
		"GATEWORK_HOME":        r.Environ["GATEWORK_HOME"],
		"GATEWORK_ENVIRONMENT": r.Environ["GATEWORK_ENVIRONMENT"],
	}
	r.Source = nil
	return r
}

func (r Runtime) migrationCommand() *cobra.Command {
	var dry bool
	var source string
	migrate := &cobra.Command{Use: "migrate", Short: "只读预览旧配置转换，不复制配置和凭据", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if !dry || source == "" {
			return fmt.Errorf("%w: 需要 --from-config DIR --dry-run", ncli.ErrUsage)
		}
		report, err := previewMigration(c.Context(), r.env(), source)
		if err != nil {
			return err
		}
		if machine, _ := c.Flags().GetBool("json"); machine {
			return ncli.WriteCommandResult(c, report, nil)
		}
		for _, entry := range report.Files {
			if err = term.Printf(c.OutOrStdout(), "%s → %s  %s\n", entry.Source, term.SingleLine(entry.Destination), strings.Join(entry.Review, ", ")); err != nil {
				return err
			}
		}
		return term.Printf(c.OutOrStdout(), "仅预览。凭据单独交付，旧状态只读保留，缓存重建。\n")
	}}
	migrate.Flags().StringVar(&source, "from-config", "", "明确指定旧配置目录")
	migrate.Flags().BoolVar(&dry, "dry-run", false, "仅预览（必需）")
	return migrate
}

func doctorReport(ctx context.Context, e bootstrap.Env) (locationsReport, error) {
	report, err := locations(ctx, e, "", "")
	if err != nil {
		return report, err
	}
	l, err := bootstrap.ResolveLayout(e)
	if err != nil {
		return report, err
	}
	if _, err = l.Read(ctx); err != nil {
		return report, errors.Join(bootstrap.ErrConfig, err)
	}
	if err = l.CheckEnvironment(report.Environment); err != nil {
		return report, err
	}
	if err = checkDocuments(ctx, e, l, report.Environment); err != nil {
		return report, err
	}
	for _, item := range report.Paths {
		st, statErr := os.Lstat(item.Path)
		if errors.Is(statErr, fs.ErrNotExist) {
			continue
		}
		if statErr != nil || st.Mode().Perm()&0077 != 0 {
			return report, fmt.Errorf("%w: %s/%s 权限无效", bootstrap.ErrConfig, item.Purpose, item.Module)
		}
	}
	profile, err := e.ReadEnvironment(ctx, "", "")
	if err != nil {
		return report, err
	}
	if profile != nil {
		return report, profile.CheckInventory()
	}
	return report, nil
}

func (r Runtime) validateEnvironments(ctx context.Context) ([]string, error) {
	l, err := bootstrap.ResolveLayout(r.env())
	if err != nil {
		return nil, err
	}
	names, err := l.Environments()
	if err != nil {
		return nil, err
	}
	root, err := l.Read(ctx)
	if err != nil {
		return nil, err
	}
	if root.DefaultEnvironment != "" {
		if err := l.RequireEnvironment(root.DefaultEnvironment); err != nil {
			return nil, err
		}
	}
	r = r.layoutCheck()
	for _, name := range names {
		r.Environ["GATEWORK_ENVIRONMENT"] = name
		if name == "default" {
			delete(r.Environ, "GATEWORK_ENVIRONMENT")
		}
		if _, err = doctorReport(ctx, r.env()); err != nil {
			return nil, err
		}
		s, _, err := r.load(ctx, options{})
		if err != nil {
			return nil, err
		}
		if s.Inventory != "" || s.Netdisco.URL != "" {
			if err = r.validateSource(ctx, s); err != nil {
				return nil, err
			}
		}
	}
	return names, nil
}

func (r Runtime) initSettings(c *cobra.Command, explicit string) (path, environment string, err error) {
	env := r.env()
	chosen, _ := c.Flags().GetStringArray("module")
	interactive, _ := c.Flags().GetBool("interactive")
	if !env.Managed() {
		if interactive || len(chosen) > 0 {
			return "", "", ncli.ErrUsage
		}
		path, err = initialize(c.Context(), env)
		return path, "", err
	}
	env.Environ = maps.Clone(env.Environ)
	if explicit != "" {
		env.Environ["GATEWORK_ENVIRONMENT"] = explicit
	}
	var reader *bufio.Reader
	if interactive {
		machine, _ := c.Flags().GetBool("json")
		f, ok := r.In.(*os.File)
		format, _ := c.Flags().GetString("format")
		if !ok || machine || format == "json" || !xterm.IsTerminal(int(f.Fd())) {
			return "", "", fmt.Errorf("%w: --interactive 需要交互终端，不能使用 JSON", ncli.ErrUsage)
		}
		reader = bufio.NewReader(f)
		ask := func(label string) (string, error) {
			if _, err := fmt.Fprint(c.ErrOrStderr(), label); err != nil {
				return "", err
			}
			text, err := reader.ReadString('\n')
			return strings.TrimSpace(text), err
		}
		name, err := ask("环境名称 [" + env.EnvironmentName(nil) + "] ")
		if err != nil {
			return "", "", err
		}
		if name != "" {
			env.Environ["GATEWORK_ENVIRONMENT"] = name
		}
		mods, err := ask("可选模块名，用空格分隔，回车跳过 ")
		if err != nil {
			return "", "", err
		}
		chosen = append(chosen, strings.Fields(mods)...)
	}
	for _, m := range chosen {
		if !slices.ContainsFunc(modules(), func(s bootstrap.ModuleSpec) bool { return m == s.Name }) {
			return "", "", ncli.WithIssue(ncli.ErrUsage, "module", "invalid_value")
		}
	}
	layout, err := bootstrap.ResolveLayout(env)
	if err != nil {
		return "", "", err
	}
	name := env.EnvironmentName(nil)
	if _, err = layout.Environment(name); err != nil {
		return "", "", err
	}
	if reader != nil {
		if _, err = fmt.Fprintf(c.ErrOrStderr(), "在 %s 创建环境 %s，模块 %v，保留已有文件。确认 [y/N] ", layout.Root(), name, chosen); err != nil {
			return "", "", err
		}
		reply, err := reader.ReadString('\n')
		if err != nil || !strings.EqualFold(strings.TrimSpace(reply), "y") {
			return "", "", context.Canceled
		}
	}
	path, err = initializeLayout(c.Context(), env, chosen...)
	return path, name, err
}
