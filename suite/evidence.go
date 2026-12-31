package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// The evidence command deliberately accepts only evidence provider operations.
// Only the in-memory Fabric preview is permitted to request a plan grant.
// Handoffs, saved plans and device changes stay outside this command.
func evidenceRoute(op operator.Operation) bool {
	if op.ID == complianceID {
		return op.Effect == "read"
	}
	if fabric.IsAtomic(op.ID) {
		return op.Effect == "read" || op.ID == "fabric.change.preview" && op.Effect == "plan" || (op.ID == "fabric.refresh.one" || op.ID == "fabric.workflow.refresh") && op.Effect == "collect"
	}
	module, action, _ := strings.Cut(op.ID, ".")
	if !slices.Contains([]string{"swtele", "fabric", "wireless", "baseline"}, module) {
		return false
	}
	switch action {
	case "collect.preview":
		return module == "fabric" && op.Effect == "read"
	case "diagnose":
		return op.Effect == "read" && (module == "fabric" || module == "baseline")
	case "report.list", "device.resolve", "sources", "rules", "assess", "findings", "gaps", "compare", "finding.recheck", "standard.explain", "finding.repair_preview":
		return module == "baseline" && op.Effect == "read"
	case "refresh.one":
		return module == "baseline" && op.Effect == "collect"
	case "collections", "members", "model", "current":
		return op.Effect == "read"
	case "coverage", "redundancy", "collection.resolve", "ap.peers", "risk.summary",
		"controller.list", "controller.get", "ap.list", "ap.get", "ap.check", "radio.list", "bss.list", "config.aps", "config.services", "service.check", "radio.check",
		"client.list", "client.associations", "auth.sessions", "client.diagnose", "assessment.list":
		return module == "wireless" && op.Effect == "read"
	case "risk.list", "risk.compare", "reproject":
		return op.Effect == "read" && (module == "fabric" || module == "wireless" || op.ID == "baseline.risk.compare")
	case "refresh":
		return op.Effect == "collect"
	}
	return false
}

func evidenceCommand() *cobra.Command {
	c := evidenceDeclaration()
	c.RunE = runEvidence
	c.SetHelpFunc(evidenceHelp)
	return c
}

func wireFlagName(_ *pflag.FlagSet, name string) pflag.NormalizedName {
	return pflag.NormalizedName(strings.ReplaceAll(name, "_", "-"))
}

func evidenceDeclaration() *cobra.Command {
	c := &cobra.Command{Use: "evidence 模块.操作", Short: "查询批次、基线偏差、无线对象与 Fabric 风险，或按选择器显式补采", GroupID: "network", Args: cobra.ExactArgs(1),
		Example: "  netops evidence fabric.workflow --task status\n  netops evidence fabric.workflow --task locate --target 192.0.2.8 --allow-field ip\n  netops evidence fabric.collections --limit 5\n  netops evidence fabric.members --collection-id ID\n  netops evidence fabric.model --collection-id ID --device-key KEY --table nve_vnis\n  netops evidence baseline.rules --topic clock --platform h3c\n  netops evidence wireless.controller.list\n  netops evidence wireless.collection.resolve --operation ap.list\n  netops evidence wireless.ap.list --collection-id ID --device-key KEY --ap-id 3 --inventory-only\n  netops evidence wireless.ap.peers --collection-id ID --device-key KEY --ap-key AP\n  netops evidence wireless.risk.summary --collection-id ID --confirmation needs_verification\n  netops evidence wireless.client.diagnose --collection-id ID --target 192.0.2.10\n  netops evidence wireless.coverage\n  netops evidence wireless.redundancy\n  netops evidence wireless.config.aps --collection-id ID --device-key KEY\n  netops evidence wireless.ap.check --collection-id ID --device-key KEY\n  netops evidence wireless.radio.check --collection-id ID --device-key KEY --ap-key AP --radio-id 1\n  netops evidence wireless.service.check --collection-id ID --device-key KEY --target 02:00:5e:20:00:11\n  netops evidence wireless.risk.compare --before OLD --after NEW\n  netops evidence fabric.fact.list --collection-id ID --fields up,asn\n  netops evidence fabric.risk.compare --before OLD_EVALUATION --after NEW_EVALUATION\n  netops evidence fabric.baseline.evaluate --collection-id ID --subject-id REF\n  netops evidence netops.fabric.compliance --fabric-collection-id ID --baseline-collection-id BASE --subject-id REF\n  netops evidence fabric.refresh.one --collection-id ID --subject-id REF --dimension configuration\n  netops evidence fabric.route.receipts --ip 192.0.2.8 --vrf default --allow-field ip"}
	f := c.Flags()
	// Operator.CommandLine emits literal wire names such as collection_id.
	// Normalize these aliases to the hyphenated flags shown by --help.
	f.SetNormalizeFunc(wireFlagName)
	f.String("collection-id", "", "固定采集批次")
	f.String("previous-collection-id", "", "区域对比使用的较早批次")
	f.String("fabric-collection-id", "", "关联配置合规结果的 Fabric 批次")
	f.String("baseline-collection-id", "", "已有独立 Baseline 策略结果的批次")
	f.String("device-key", "", "该批次中的设备键")
	f.String("table", "", "模型表名，见 describe 模块.model")
	addWirelessEvidenceFlags(f)
	f.String("rule", "", "无线巡检规则 ID 或基线规则目录返回的引用")
	f.String("severity", "", "风险级别")
	f.String("before", "", "上一页的 next_before、无线较早批次 ID 或 Fabric 较早评估 ID")
	f.String("after", "", "无线较晚批次 ID 或 Fabric 较晚评估 ID")
	f.String("cursor", "", "上一页返回的 next_cursor")
	f.Bool("recheck", false, "用原任务引用核对最新可见批次，不采集")
	f.String("context-ref", "", "使用同一身份和字段许可续查 Fabric 工作流")
	f.String("access-cursor", "", "续查检修影响明细")
	f.String("digest", "", "明确授权补采时提供预览摘要")
	f.String("refresh-cursor", "", "固定原批次，续查 Fabric 补采建议")
	f.String("subject-id", "", "授权范围内的对象 ID")
	f.String("evidence-id", "", "证据引用")
	f.String("evaluation-id", "", "评估 ID")
	f.String("kind", "", "对象种类")
	addFabricEvidenceFlags(f)
	addBaselineEvidenceFlags(f)
	f.Int("limit", 0, "每页 1 到 100 条，缺省按模块设置，基线 20 条")
	f.Int("offset", 0, "跳过的结果条数")
	f.Bool("all", false, "显式选择整个环境，仅限支持整网刷新的模块，SWTele 不支持")
	f.StringArray("dimension", nil, "查询或刷新指定采集维度，可重复")
	f.StringArray("select", nil, "刷新时必须显式选择设备，可重复")
	f.StringArray("exclude", nil, "从刷新范围排除设备，可重复")
	return c
}

func addWirelessEvidenceFlags(f *pflag.FlagSet) {
	f.String("operation", "", "选择无线批次的目标查询短名，如 ap.list 或 risk.summary")
	f.String("mgmt-ip", "", "无线控制器管理 IP")
	f.Int("ap-id", 0, "控制器内的 AP 编号")
	f.String("ap-ip", "", "AP 完整 IP 地址")
	f.Bool("inventory-only", false, "仅读取 AP 清单，跳过终端计数")
	f.String("confirmation", "", "无线风险核实状态 observed 或 needs_verification")
	f.String("ap-key", "", "控制器内的 AP 关联键")
	f.Int("radio-id", 0, "射频编号，从 1 开始")
	f.String("ap-state", "", "AP 状态 Run、Idle 或 unknown")
	f.Int("min-usage-percent", 0, "射频实测利用率下限，包含此值")
	f.Int("rssi-below", 0, "筛选正值信号读数小于此值的无线终端")
	f.String("target", "", "Fabric 目标、基线设备名、资产 ID 或管理地址、无线终端 IP 或 MAC，认证会话仅支持 MAC")
	f.Bool("weak", false, "筛选弱信号终端")
}

func addFabricEvidenceFlags(f *pflag.FlagSet) {
	f.String("task", "", "Fabric 任务 status、locate、path、impact、peers 或 gateway")
	f.String("source", "", "Fabric 路径的起点")
	f.String("name", "", "精确匹配获权名称")
	f.String("mac", "", "精确匹配获权 MAC")
	f.String("ip", "", "精确匹配获权 IP")
	f.StringSlice("fields", nil, "指定事实属性，可重复")
	f.StringSlice("allow-field", nil, "本地显式许可 ip、mac、hostname、interface_description")
	f.String("scenario", "", "诊断场景 connectivity、overlay、vpc、segment 或 endpoint、maintenance")
	f.String("attribute", "", "事实属性")
	f.String("predicate", "", "关系种类")
	f.String("rule-id", "", "Fabric 规则 ID")
	f.String("region", "", "区域")
	f.String("layer", "", "邻接层 underlay 或 overlay")
	f.String("protocol", "", "邻接协议")
	f.Bool("issues", false, "仅查看异常与待核")
	f.Bool("failures-only", false, "仅查看确认异常")
	f.String("vrf", "", "路由域")
	f.String("source-id", "", "参考设备或路径起点对象 ID")
	f.String("target-id", "", "目标设备或路径终点对象 ID")
	f.String("change", "", "增量变更类型")
	f.Int("vlan", 0, "VLAN")
	f.Int("vni", 0, "VNI")
}

func addBaselineEvidenceFlags(f *pflag.FlagSet) {
	f.String("snapshot-id", "", "固定配置快照 ID")
	f.Bool("latest", false, "选择唯一的最近可信配置，或在报告目录中查找范围一致且次序唯一的最近两份报告")
	f.String("report-ref", "", "通过 baseline.report.list 或 baseline.sources 取得的正式报告引用")
	f.String("before-ref", "", "上一份正式报告的 report_ref")
	f.String("after-ref", "", "后一份正式报告的 report_ref")
	f.String("group-ref", "", "固定报告中分组行的 group_ref，查看该组问题或缺证")
	f.String("assessment-ref", "", "沿用前一次基线评估返回的 assessment_ref")
	f.String("state", "", "偏差状态 open、waived、all 或两份报告间的变化状态，如 new、persistent、observed_pass")
	f.String("view", "", "基线结果视图，指定 compact 共享设备和证据引用")
	f.String("group-by", "", "按 rule、site、device 或 platform 汇总基线风险")
	f.String("report", "", "环境工件目录内的正式报告或分片目录")
	f.String("patrol-ref", "", "巡检返回的原始观测对象引用")
	f.String("finding-id", "", "问题标识")
	f.StringArray("finding-ids", nil, "按正式报告选择批量整改的问题标识，可重复")
	f.String("topic", "", "按单个基线专项筛选规则")
	f.String("platform", "", "按设备平台筛选基线规则")
	f.Bool("objects", false, "基线巡检按对象显示判定")
	f.String("revision", "", "续页时传递第一页的 revision")
}

// bindEvidenceReads captures the actual CLI flag types in the SDK's immutable
// argv renderer. Keep the provider's handler, access and narrower wire contract.
func bindEvidenceReads(ops []operator.Operation) {
	root := &cobra.Command{Use: "netops"}
	root.PersistentFlags().String("environment", "", "")
	cmd := evidenceDeclaration()
	root.AddCommand(cmd)
	for i, source := range ops {
		if !evidenceRoute(source) {
			continue
		}
		if source.Effect == "read" || source.Effect == "plan" || source.Effect == "collect" {
			props, _ := source.InputSchema["properties"].(input)
			flags := slices.DeleteFunc(slices.Sorted(maps.Keys(props)), func(key string) bool { return key == "environment" })
			route := operator.Route{Path: "evidence", Action: source.ID, Effect: source.Effect,
				Fixed: []string{source.ID}, Flags: strings.Join(flags, " ")}
			bound, err := source.WithCommandRoute(cmd, route)
			if err != nil {
				panic(err) // Internal catalog and CLI declarations disagree.
			}
			ops[i] = bound
		}
		ops[i].Route = []string{"netops", "evidence", source.ID}
		ops[i].Usage = strings.Join(ops[i].Route, " ")
	}
}

// Keep all explicitly supplied constraints, including false and zero. The
// provider's schema must reject arguments belonging to a different operation.
func evidenceArguments(f *pflag.FlagSet) (input, error) {
	fields := input{}
	var err error
	for _, name := range []string{
		"environment", "collection-id", "previous-collection-id", "fabric-collection-id", "baseline-collection-id", "device-key", "table", "before", "limit", "offset", "select", "exclude", "dimension",
		"operation", "mgmt-ip", "ap-id", "ap-ip", "inventory-only", "confirmation",
		"ap-key", "radio-id", "ap-state", "min-usage-percent", "rssi-below", "target", "weak", "rule", "severity", "after",
		"report", "report-ref", "before-ref", "after-ref", "group-by", "group-ref", "assessment-ref", "patrol-ref", "state", "view", "latest", "topic", "platform", "objects", "finding-id", "finding-ids", "snapshot-id", "revision",
		"cursor", "recheck", "context-ref", "access-cursor", "digest", "refresh-cursor", "subject-id", "evidence-id", "evaluation-id", "kind", "attribute", "predicate", "rule-id",
		"task", "source", "region", "vrf", "issues", "failures-only", "protocol", "layer", "source-id", "target-id", "change", "vlan", "vni", "name", "mac", "ip", "fields", "scenario",
	} {
		if !f.Changed(name) {
			continue
		}
		key := strings.ReplaceAll(name, "-", "_")
		switch name {
		case "recheck", "issues", "failures-only", "weak", "objects", "inventory-only", "latest":
			fields[key], err = f.GetBool(name)
		case "limit", "offset", "ap-id", "radio-id", "min-usage-percent", "rssi-below", "vlan", "vni":
			fields[key], err = f.GetInt(name)
		case "fields":
			fields[key], err = f.GetStringSlice(name)
		case "select", "exclude", "dimension", "finding-ids":
			fields[key], err = f.GetStringArray(name)
		default:
			fields[key], err = f.GetString(name)
		}
		if err != nil {
			return nil, err
		}
	}
	return fields, nil
}

func setEvidenceResultSchema(c *cobra.Command, op operator.Operation) {
	props, _ := op.OutputSchema["properties"].(input)
	v, _ := props["result_version"].(input)
	version := "1"
	if x := v["const"]; x != nil {
		version = fmt.Sprint(x)
	}
	ncli.SetResultSchema(c, op.ID+".v"+version)
}

func runEvidence(c *cobra.Command, args []string) error {
	var op operator.Operation
	var atomic []operator.Operation
	var err error
	if strings.HasPrefix(args[0], "baseline.") && args[0] != "baseline.refresh" {
		atomic = baseline.AtomicOperations()
		op, err = lookup(atomic, args[0])
	} else {
		op, err = lookup(followUpOperations(), args[0])
	}
	if err != nil || !evidenceRoute(op) {
		return fmt.Errorf("%w: 仅支持证据查询、基线原子巡检、无线与 Fabric 诊断、离线预览和显式补采", ncli.ErrUsage)
	}
	setEvidenceResultSchema(c, op)
	registry, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		return err
	}
	f := c.Flags()
	fields, err := evidenceArguments(f)
	if err != nil {
		return err
	}
	if (op.ID == "baseline.refresh.one" || op.ID == "fabric.refresh.one" || op.ID == "fabric.workflow.refresh") && f.Changed("all") {
		return ncli.WithIssue(ncli.ErrUsage, "all", "constraint")
	}
	if all, _ := f.GetBool("all"); all {
		if op.ID == "swtele.refresh" || op.Effect != "collect" || f.Changed("select") {
			return ncli.WithIssue(ncli.ErrUsage, "all", "constraint")
		}
		fields["select"] = allManagementAddresses()
	}
	// This is a netops command. Resolve its suite environment once, before
	// handing off to a provider with potentially different local defaults.
	if !f.Changed("environment") {
		_, env, _, err := database(c.Context(), "")
		if err != nil {
			return err
		}
		fields["environment"] = env
	}
	ctx, err := evidenceCaller(c, op, fields)
	if err != nil {
		return err
	}
	doc, err := registry.Call(ctx, op.ID, fields, operator.Grants{"collect": op.Effect == "collect", "plan": op.ID == "fabric.change.preview"})
	if errors.Is(err, operator.ErrArguments) {
		issue := operator.ErrorIssue(err)
		if issue.Code == "revision_changed" {
			return term.WithIssue(fmt.Errorf("%w: 查询内容已变更，请从第一页重新读取", ncli.ErrUsage), term.Issue{Code: "revision_changed", Field: "revision"})
		}
		return ncli.WithIssue(fmt.Errorf("%w: %s 参数无效 %s，使用 netops describe %s 查看契约", ncli.ErrUsage, op.ID, issue.Field, op.ID), issue.Field, issue.Reason)
	}
	if err != nil {
		return err
	}
	switch {
	case machine(c):
		err = writeOperation(c, doc)
	case atomic != nil:
		err = renderBaselineEvidence(c.OutOrStdout(), doc, fields, atomic)
	default:
		err = renderEvidence(c, doc)
	}
	if err != nil {
		return err
	}
	return reportedStatus(doc)
}

// Select the full inventory without relying on a hostname or device label.
func allManagementAddresses() []string { return []string{"ip=0.0.0.0/0", "ip=::/0"} }

// Render only the provider's public projection. Structured results keep their native schema.
func renderEvidence(c *cobra.Command, doc input) error {
	if name := property(doc, "operation"); name == "fabric.workflow.refresh" || name == "fabric.workflow.refresh.preview" {
		return renderTaskRefresh(c, doc)
	}
	if property(doc, "operation") == "fabric.workflow" {
		return renderSuiteWorkflow(c, doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	var v struct {
		Operation, Status string
		Result            input
		Issues            []struct{ Code string }
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err = decoder.Decode(&v); err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, term.SingleLine(v.Operation), v.Status)
	for _, issue := range v.Issues {
		fmt.Fprintln(w, term.SingleLine(issue.Code))
	}
	var rows []input
	for _, key := range []string{"collections", "members", "rows"} {
		if list, ok := v.Result[key].([]any); ok {
			for _, val := range list {
				if row, ok := val.(input); ok {
					rows = append(rows, row)
				}
			}
			delete(v.Result, key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(v.Result)) {
		if key != "observations" {
			fmt.Fprintln(w, term.SingleLine(key), " ", term.SingleLine(fmt.Sprint(v.Result[key])))
		}
	}
	renderEvidenceRows(w, rows)
	for _, field := range []string{"cursor", "before"} {
		if token := property(v.Result, "next_"+field); token != "" {
			fmt.Fprintln(w, "下一页保留原查询条件，并使用", term.ShellCommand([]string{"--" + field, token}))
		}
	}
	if next, ok := v.Result["next_offset"].(json.Number); ok && next != "0" {
		hint := "下一页 --offset " + next.String()
		if revision := property(v.Result, "revision"); revision != "" {
			hint += " --revision " + revision
		}
		fmt.Fprintln(w, term.SingleLine(hint))
	}
	return w.Flush()
}

func renderEvidenceRows(w *tabwriter.Writer, rows []input) {
	headers := map[string]bool{}
	for _, row := range rows {
		for key := range row {
			headers[key] = true
		}
	}
	keys := slices.Sorted(maps.Keys(headers))
	if len(keys) > 0 {
		fmt.Fprintln(w, strings.Join(keys, "	"))
	}
	for _, row := range rows {
		var cells []string
		for _, key := range keys {
			value := "-"
			if v, ok := row[key]; ok {
				value = term.SingleLine(fmt.Sprint(v))
			}
			cells = append(cells, value)
		}
		fmt.Fprintln(w, strings.Join(cells, "	"))
	}
}

func evidenceCaller(c *cobra.Command, op operator.Operation, args input) (context.Context, error) {
	scoped := fabric.IsAtomic(op.ID) || op.ID == "fabric.collect.preview" || op.ID == complianceID
	if c.Flags().Changed("allow-field") && !scoped {
		return nil, ncli.WithIssue(ncli.ErrUsage, "allow-field", "constraint")
	}
	fields, err := c.Flags().GetStringSlice("allow-field")
	if err != nil {
		return nil, err
	}
	if err := checkFabricInputs(op, args, fields); err != nil {
		return nil, err
	}
	if !scoped {
		return c.Context(), nil
	}
	ctx, err := fabric.WithLocalFields(c.Context(), property(args, "environment"), fields)
	if err != nil && !errors.Is(err, ncli.ErrUsage) && !errors.Is(err, operator.ErrDenied) {
		return nil, term.WithIssue(err, term.Issue{Code: "operation_failed", Reason: "fabric_identity"})
	}
	return ctx, err
}

// Include the atomic read and scoped refresh routes in local CLI discovery.
// Compatibility operations keep their original names and selectors.
func cliCatalog() []operator.Operation {
	ops := buildCatalog()
	atomic := baseline.AtomicOperations()
	bindEvidenceReads(atomic)
	for _, item := range atomic {
		if item.ID == "baseline.patrol" || item.ID == "baseline.review" {
			continue
		} // Native patrol is already in the module catalog.
		item.Route = []string{"netops", "evidence", item.ID}
		item.Usage = strings.Join(item.Route, " ")
		if i := slices.IndexFunc(ops, func(o operator.Operation) bool { return o.ID == item.ID }); i >= 0 {
			ops[i] = item
		} else {
			ops = append(ops, item)
		}
	}
	slices.SortFunc(ops, func(a, b operator.Operation) int { return strings.Compare(a.ID, b.ID) })
	return ops
}
