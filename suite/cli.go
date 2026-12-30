package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// Register adds cross-domain tasks to the operator CLI.
func Register(root *cobra.Command) {
	group := StatusCommand("cli", func() ([]operator.Operation, error) { return cliCatalog(), nil })
	group.GroupID = "network"
	overview := patrol.Overview(patrolSources())
	overview.GroupID = "network"
	root.AddCommand(group, overview)
	registerQueries(root)
	for _, spec := range inspections {
		root.AddCommand(spec.command())
	}
	root.AddCommand(historyCommand(), compareCommand(), evidenceCommand(), diagnoseCommand(), pathCommand(), describeCommand(), exportCommand(), migrationCommand())
	routeChange(root)
	for _, cmd := range root.Commands() {
		switch cmd.Name() {
		case "jobs":
			cmd.AddCommand(jobsStatusCommand())
		case "patrol", "evidence", "diagnose", "path", "check", "locate", "compare":
			cmd.PreRunE = validateSuiteSettings
		}
	}
}

// The aggregate operations resolve one shared environment. Never silently
// interpret a provider's settings or credential switches in another module.
func validateSuiteSettings(c *cobra.Command, _ []string) error {
	for _, name := range []string{"settings", "no-settings", "env-file"} {
		if c.Flags().Changed(name) {
			return ncli.WithIssue(fmt.Errorf("%w: %s 不支持 --%s，请使用 --environment", ncli.ErrUsage, c.Name(), name), name, "unsupported")
		}
	}
	return nil
}

func registerQueries(root *cobra.Command) {
	for _, action := range []string{"locate", "check"} {
		var opts queryOptions
		var selection, exclusion []string
		op := queryOperation("check", "按设备查看巡检结果", check)
		use := "check"
		validate := cobra.NoArgs
		if action == "locate" {
			op = queryOperation(action, "按 IP 或 MAC 定位终端", locate)
			use = "locate IP或MAC"
			validate = cobra.ExactArgs(1)
		}
		cmd := &cobra.Command{Use: use, Short: op.Description, Args: validate, GroupID: "network", RunE: func(c *cobra.Command, args []string) error {
			env, _ := c.Flags().GetString("environment")
			argsIn := input{"environment": env, "collection": opts.collection, "limit": opts.limit, "offset": opts.offset}
			if action == "locate" {
				argsIn["target"] = args[0]
				opts.addLocationScope(c, argsIn)
			} else {
				argsIn["select"], argsIn["exclude"] = selection, exclusion
			}
			doc, err := op.Invoke(c.Context(), argsIn)
			if err != nil {
				return err
			}
			if err := render(c, doc); err != nil {
				return err
			}
			return reportedStatus(doc)
		}}
		opts.bind(cmd)
		if action == "check" {
			cmd.Flags().StringArrayVar(&selection, "select", nil, "纳入设备，可重复")
			cmd.Flags().StringArrayVar(&exclusion, "exclude", nil, "排除设备，可重复")
		}
		root.AddCommand(cmd)
	}
}

func (o *queryOptions) addLocationScope(c *cobra.Command, argsIn input) {
	for name, value := range map[string]string{"site": o.site, "region": o.region, "vrf": o.vrf} {
		if value != "" {
			argsIn[name] = value
		}
	}
	if c.Flags().Changed("vlan") {
		argsIn["vlan"] = o.vlan
	}
	if c.Flags().Changed("vni") {
		argsIn["vni"] = o.vni
	}
}

func describeCommand() *cobra.Command {
	var module, task string
	var limit, offset int
	var full bool
	cmd := &cobra.Command{Use: "describe [操作ID]", Short: "按模块和业务任务查看操作，指定 ID 显示完整契约", Args: cobra.MaximumNArgs(1), GroupID: "network", RunE: func(c *cobra.Command, args []string) error {
		fields := input{}
		if len(args) > 0 {
			fields["operation"] = args[0]
		}
		if module != "" {
			fields["module"] = module
		}
		if task != "" {
			fields["task"] = task
		}
		if c.Flags().Changed("limit") {
			fields["limit"] = limit
		}
		if c.Flags().Changed("offset") {
			fields["offset"] = offset
		}
		if full {
			fields["full"] = true
		}
		doc, err := describe(cliCatalog(), fields)
		if err != nil {
			return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
		}
		return renderCatalog(c, doc)
	}}
	cmd.Flags().StringVar(&module, "module", "", "按模块筛选，如 fabric")
	cmd.Flags().StringVar(&task, "task", "", "按业务任务筛选，如 change，Fabric 可用定位、路径、维护、布线、故障、网关、邻居")
	cmd.Flags().IntVar(&limit, "limit", catalogPageSize, "每页操作数（最多 100）")
	cmd.Flags().IntVar(&offset, "offset", 0, "从第几项开始（自零计）")
	cmd.Flags().BoolVar(&full, "full", false, "兼容旧版，列出所有操作的完整契约")
	ncli.SetResultSchema(cmd, "netops.describe.v2")
	return cmd
}

func writeOperation(c *cobra.Command, doc input) error {
	return term.WriteOutcome(c.OutOrStdout(), term.OperationDocument("", term.RequestID(c.Context()), doc))
}

func renderCatalog(c *cobra.Command, doc input) error {
	w := c.OutOrStdout()
	if machine(c) {
		return writeOperation(c, doc)
	}
	switch data := doc["result"].(type) {
	case operator.Operation:
		if strings.HasPrefix(data.ID, "fabric.") && evidenceRoute(data) {
			return renderFabricHelp(w, data, "")
		}
		if err := term.Printf(w, "%s  %s\n命令  %s\n效果  %s\n", data.ID, data.Description, strings.Join(data.Route, " "), data.Effect); err != nil {
			return err
		}
		props, _ := data.InputSchema["properties"].(input)
		for _, name := range slices.Sorted(maps.Keys(props)) {
			rule, _ := json.Marshal(props[name])
			if err := term.Printf(w, "  %s  %s\n", name, rule); err != nil {
				return err
			}
		}
	case []catalogRow:
		return renderCatalogRows(c, doc, data)
	case []operator.Operation:
		for _, op := range data {
			if err := term.Printf(w, "%-36s %-14s %s\n", op.ID, op.Effect, op.Description); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderCatalogRows(c *cobra.Command, doc input, data []catalogRow) error {
	w := c.OutOrStdout()
	if len(data) == 0 {
		if page, _ := doc["pagination"].(input); page["total"] != 0 {
			return term.Printf(w, "共 %v 项，当前页为空。请减小 --offset。\n", page["total"])
		}
		if module, _ := c.Flags().GetString("module"); module == "fabric" {
			return term.Printf(w, "没有匹配的 Fabric 操作。可选总览、定位、路径、维护、网关、邻居、布线或资源。示例  netops describe --module fabric --task 维护\n")
		}
		return term.Printf(w, "没有匹配的操作。请检查 --module 或去掉 --task 浏览目录。\n")
	}
	if task, _ := c.Flags().GetString("task"); data[0].ID == "fabric.workflow" {
		if choice, _ := fabricTaskAliases(task); choice != "" {
			if err := term.Printf(w, "从这里开始  netops evidence fabric.workflow --task %s --help\n", choice); err != nil {
				return err
			}
		}
	}
	for _, row := range data {
		if err := term.Printf(w, "%-36s %-14s %s\n", row.ID, row.Effect, row.Description); err != nil {
			return err
		}
	}
	p, _ := doc["pagination"].(input)
	if next, ok := p["next_offset"]; ok {
		return term.Printf(w, "共 %v 项，下一页使用 --offset %v。\n", p["total"], next)
	}
	return nil
}

func exportCommand() *cobra.Command {
	var dest, id string
	var full bool
	exp := &cobra.Command{Use: "export", Short: "导出结构化 SQLite、私有备份或指定证据的 .txt 原文", Args: cobra.NoArgs, GroupID: "evidence", RunE: func(c *cobra.Command, _ []string) error {
		if dest == "" {
			return ncli.WithIssue(fmt.Errorf("%w: 缺少 --output 目标文件", ncli.ErrUsage), "output", "required")
		}
		if id != "" && !strings.HasSuffix(strings.ToLower(dest), ".txt") {
			return ncli.WithIssue(fmt.Errorf("%w: 观测原文的目标文件须以 .txt 结尾", ncli.ErrUsage), "output", "invalid_value")
		}
		name, _ := c.Flags().GetString("environment")
		_, _, path, err := database(c.Context(), name)
		if err != nil {
			return err
		}
		receipt, err := store.WriteExport(c.Context(), path, dest, id, full)
		if err != nil {
			return fmt.Errorf("导出失败: %w", err)
		}
		if machine(c) {
			return ncli.WriteCommandResult(c, receipt, nil)
		}
		return term.Printf(c.OutOrStdout(), "已导出到 %s\n", term.SingleLine(dest))
	}}
	ncli.SetResultSchema(exp, "netops.export.v2")
	exp.Flags().StringVarP(&dest, "output", "o", "", "新文件路径")
	exp.Flags().StringVar(&id, "evidence", "", "要导出的观测 ID")
	exp.Flags().BoolVar(&full, "private", false, "包括原始资料的私有完整备份")
	exp.MarkFlagsMutuallyExclusive("private", "evidence")
	return exp
}

func migrationCommand() *cobra.Command {
	return &cobra.Command{Use: "migrate", Hidden: true, DisableFlagParsing: true, RunE: func(_ *cobra.Command, _ []string) error {
		return ncli.WithIssue(fmt.Errorf("%w: v2 使用独立数据目录。请用原工具只读查看历史数据并重新采集", ncli.ErrUsage), "migrate", "rebuild_in_v2")
	}}
}

func machine(c *cobra.Command) bool {
	j, _ := c.Flags().GetBool("json")
	f, _ := c.Flags().GetString("format")
	return j || f == "json"
}

func queryRowText(r input) string {
	cols := []string{}
	for _, k := range []string{"module", "device_id", "subject", "kind", "location", "observed_at", "rule", "severity", "status", "collection_id"} {
		if s := safeField(r[k]); s != "" {
			if k == "kind" && r["module"] == "swtele" {
				switch s {
				case "arp_binding":
					s = "ARP 绑定"
				case "mac_forwarding_port":
					s = "MAC 学习口"
				}
			}
			cols = append(cols, term.SingleLine(s))
		}
	}
	for _, field := range []struct{ key, label string }{{"site", "站点"}, {"vlan", "VLAN"}, {"region", "区域"}, {"vrf", "VRF"}, {"vni", "VNI"}} {
		if v := safeField(r[field.key]); v != "" {
			cols = append(cols, field.label+" "+term.SingleLine(v))
		}
	}
	if r["module"] == "fabric" {
		if key := safeField(r["device_key"]); key != "" {
			cols = append(cols, "设备 "+term.SingleLine(key))
		}
	}
	if r["stale"] == true {
		cols = append(cols, "时效待核")
	}
	if r["incomplete"] == true {
		cols = append(cols, "仅供核查")
	}
	return strings.Join(cols, "  ")
}

func render(c *cobra.Command, doc input) error {
	w := c.OutOrStdout()
	if machine(c) {
		return writeOperation(c, doc)
	}
	rows, _ := doc["result"].([]input)
	for _, r := range rows {
		if _, err := fmt.Fprintln(w, queryRowText(r)); err != nil {
			return err
		}
	}
	if page, ok := doc["pagination"].(input); ok && page["next_offset"] != nil {
		if _, err := fmt.Fprintf(w, "共 %v 条。下一页使用 --offset %v。\n", page["total"], page["next_offset"]); err != nil {
			return err
		}
	}
	issues, _ := doc["issues"].([]input)
	for _, issue := range issues {
		if _, err := fmt.Fprintln(w, renderIssue(property(issue, "code"))); err != nil {
			return err
		}
	}
	actions, _ := doc["next_actions"].([]input)
	for _, next := range actions {
		argv, _ := next["cli"].([]string)
		if _, err := fmt.Fprintln(w, "可用命令", term.ShellCommand(argv)); err != nil {
			return err
		}
	}
	return nil
}

func routeChange(root *cobra.Command) {
	cmd, _, err := root.Find([]string{"change"})
	if err != nil {
		return
	}
	original := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		for _, action := range []string{"show", "verify", "apply"} {
			ref, _ := c.Flags().GetString(action)
			if ref == "" {
				continue
			}
			explicit, _ := c.Flags().GetString("environment")
			op, name, found, err := ownerOperation(c.Context(), explicit, ref, action, buildCatalog())
			if err != nil {
				return err
			}
			if !found {
				break
			}
			if action == "apply" {
				return showApplyHandoff(c, op, name, ref)
			}
			doc, err := op.Invoke(c.Context(), input{"reference": ref, "environment": name})
			if err != nil {
				return err
			}
			return showRouted(c, doc)
		}
		return original(c, args)
	}
}

func showApplyHandoff(c *cobra.Command, op operator.Operation, name, ref string) error {
	original := strings.Join(op.Route, " ")
	op.Route = append(slices.Clone(op.Route), "--environment", name)
	if strings.Contains(op.Usage, original) {
		op.Usage = strings.Replace(op.Usage, original, strings.Join(op.Route, " "), 1)
	} else {
		op.Usage += " " + term.ShellCommand([]string{"--environment", name})
	}
	doc := operator.HandoffWithArguments(op, input{"reference": ref})
	if machine(c) {
		if err := writeOperation(c, doc); err != nil {
			return err
		}
	} else {
		result, _ := doc["result"].(input)
		usage, _ := result["usage"].(string)
		if usage == "" {
			return errors.New("missing operator handoff")
		}
		if _, err := fmt.Fprintln(c.OutOrStdout(), usage); err != nil {
			return fmt.Errorf("write handoff: %w", err)
		}
	}
	return reportedExitError("requires_operator")
}

func changeOwner(ctx context.Context, path, ref string) (string, error) {
	var module string
	err := store.Read(ctx, path, func(db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT module FROM v1_plans WHERE plan_id=?1 UNION SELECT p.module FROM v1_attempts a JOIN v1_plans p USING(plan_id) WHERE a.attempt_id=?1`, ref).Scan(&module)
	})
	return module, err
}

// ownerOperation resolves an existing durable reference; legacy netops references
// remain readable through the original standalone handler.
func ownerOperation(ctx context.Context, explicit, ref, action string, ops []operator.Operation) (operator.Operation, string, bool, error) {
	_, name, path, err := database(ctx, explicit)
	if err != nil {
		return operator.Operation{}, "", false, err
	}
	ctx = store.WithPrivateEnvironment(ctx, name)
	module, err := changeOwner(ctx, path, ref)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, sql.ErrNoRows) {
		return operator.Operation{}, name, false, nil
	}
	if err != nil {
		return operator.Operation{}, "", false, err
	}
	if module == "netops" {
		return operator.Operation{}, name, false, nil
	}
	op, err := lookup(ops, module+".change."+action)
	return op, name, err == nil, err
}

type reportedExitError string

func (e reportedExitError) Error() string        { return string(e) }
func (e reportedExitError) ExitStatus() int      { return term.ExitStatus(string(e)) }
func (e reportedExitError) ResultStatus() string { return string(e) }

func reportedStatus(doc input) error {
	status, _ := doc["status"].(string)
	if code := term.ExitStatus(status); code != term.ExitOK {
		return reportedExitError(status)
	}
	return nil
}

func showRouted(c *cobra.Command, doc input) error {
	if machine(c) {
		if err := writeOperation(c, doc); err != nil {
			return fmt.Errorf("write change review: %w", err)
		}
	} else {
		raw, err := json.Marshal(doc["result"])
		if err != nil {
			return fmt.Errorf("read change review: %w", err)
		}
		var fields any
		if err = json.Unmarshal(raw, &fields); err != nil {
			return fmt.Errorf("read change result: %w", err)
		}
		readable, err := yaml.Marshal(fields)
		if err != nil {
			return fmt.Errorf("render change review: %w", err)
		}
		if err := term.Printf(c.OutOrStdout(), "%s  %v\n%s", doc["schema"], doc["status"], term.Sanitize(string(readable))); err != nil {
			return err
		}
	}
	return reportedStatus(doc)
}
