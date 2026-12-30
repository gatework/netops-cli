package suite

import (
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// Aliases filter only the current catalog. A keyword cannot introduce a
// capability, field or descriptor which the caller cannot already see.
func fabricTaskAliases(filter string) (workflow string, tasks []string) {
	switch strings.ToLower(strings.TrimSpace(filter)) {
	case "impact", "maintenance", "设备检修", "维护影响", "下电影响", "维护", "影响", "检修":
		return "impact", []string{"maintenance", "impact"}
	case "locate", "终端定位", "接入位置", "定位", "终端", "接入":
		return "locate", []string{"endpoint", "locate", "object"}
	case "path", "连通性", "路径分析", "访问不通", "路径", "连通", "互访":
		return "path", []string{"path"}
	case "故障", "诊断", "排障":
		return "status", []string{"diagnose", "risk"}
	case "status", "健康检查", "网络概况", "总览", "健康", "巡检":
		return "status", []string{"patrol"}
	case "布线", "接线":
		return "", []string{"template", "assign", "port", "topology"}
	case "拓扑":
		return "", []string{"topology"}
	case "peers", "邻居状态", "邻居", "邻接":
		return "peers", []string{"peers", "bgp", "ospf", "nve"}
	case "gateway", "网关检查", "网关":
		return "gateway", []string{"gateway", "segment"}
	case "资源", "容量":
		return "", []string{"capacity", "resource", "pool"}
	case "批次":
		return "", []string{"collections", "collection", "members"}
	case "变更":
		return "", []string{"change"}
	case "补采":
		return "", []string{"retry", "refresh", "collect"}
	}
	return "", nil
}

func evidenceHelp(cmd *cobra.Command, args []string) {
	f := cmd.Flags()
	if f.NArg() == 1 && strings.HasPrefix(f.Arg(0), "fabric.") && !machine(cmd) {
		if op, err := lookup(followUpOperations(), f.Arg(0)); err == nil && evidenceRoute(op) {
			// ncli.Execute checks the shared writer after Cobra runs the hook.
			task, _ := f.GetString("task")
			_ = renderFabricHelp(cmd.OutOrStdout(), op, task)
			return
		}
	}
	if parent := cmd.Parent(); parent != nil {
		parent.HelpFunc()(cmd, args)
	}
}

func requiredFields(schema input) []string {
	switch required := schema["required"].(type) {
	case []string:
		return slices.Clone(required)
	case []any:
		var out []string
		for _, v := range required {
			if k, ok := v.(string); ok {
				out = append(out, k)
			}
		}
		return out
	}
	return nil
}

func flagNames(keys []string) string {
	names := make([]string, len(keys))
	for i, key := range keys {
		names[i] = "--" + strings.ReplaceAll(key, "_", "-")
	}
	return strings.Join(names, "  ")
}

func renderFabricHelp(w io.Writer, op operator.Operation, task string) error {
	required := requiredFields(op.InputSchema)
	props, _ := op.InputSchema["properties"].(input)
	optional := slices.DeleteFunc(slices.Sorted(maps.Keys(props)), func(key string) bool {
		return slices.Contains(required, key) || op.ID == "fabric.workflow" && !workflowField(task, key)
	})
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n命令  netops evidence %s  （%s）\n", op.ID, term.SingleLine(op.Description), op.ID, op.Effect)
	if len(required) > 0 {
		fmt.Fprintln(&b, "必填 ", flagNames(required))
	}
	if len(optional) > 0 {
		fmt.Fprintln(&b, "可选 ", flagNames(optional))
	}
	switch op.ID {
	case "fabric.workflow":
		workflowHelp(&b, task)
	case "fabric.endpoint.lookup":
		b.WriteString("二选一  --ip 配合 --allow-field ip，或 --mac 配合 --allow-field mac。\n")
	case "fabric.route.lookup", "fabric.route.receipts":
		b.WriteString("使用 IP 需明确指定 --allow-field ip。\n")
	case "fabric.object.resolve":
		b.WriteString("查原值时只选一种  --ip、--mac 或 --name，分别需 --allow-field ip、mac 或 hostname。\n")
	}
	if slices.Contains(required, "collection_id") {
		b.WriteString("选择批次  netops evidence fabric.collections --limit 5\n")
		if props["source_id"] != nil || props["subject_id"] != nil || props["target_id"] != nil {
			b.WriteString("查对象引用  netops evidence fabric.object.resolve --collection-id ID\n")
		}
	}
	fmt.Fprintf(&b, "完整参数与返回结构  netops describe %s --json\n", op.ID)
	return term.Printf(w, "%s", b.String())
}

// Explain required inputs before opening the identity file. Revalidation by
// the provider remains authoritative, including all conditional constraints.
func checkFabricInputs(op operator.Operation, in input, allowed []string) error {
	if !strings.HasPrefix(op.ID, "fabric.") {
		return nil
	}
	required := requiredFields(op.InputSchema)
	if op.ID == "fabric.workflow" {
		extra, err := workflowOperands(in)
		if err != nil {
			return err
		}
		required = append(required, extra...)
	}
	missing := slices.DeleteFunc(required, func(key string) bool { return in[key] != nil })
	if len(missing) > 0 {
		return ncli.WithIssue(fmt.Errorf("%w: 缺少 %s。用 netops evidence %s --help 查看示例和取值方法", ncli.ErrUsage, flagNames(missing), op.ID), missing[0], "required")
	}
	var needs []string
	props, _ := op.InputSchema["properties"].(input)
	for _, field := range []string{"ip", "mac", "name", "source", "target"} {
		if value := property(in, field); value != "" && props[field] != nil {
			key := fabricInputField(field, value, property(in, "task"))
			if !slices.Contains(allowed, key) && !slices.Contains(needs, key) {
				needs = append(needs, key)
			}
		}
	}
	if len(needs) > 0 {
		return ncli.WithIssue(fmt.Errorf("%w: 原值查询需对应字段授权。获准后指定 --allow-field %s，或使用支持对象引用的查询", ncli.ErrUsage, strings.Join(needs, ",")), "allow-field", "required")
	}
	return nil
}

func fabricInputField(field, value, task string) string {
	switch field {
	case "name":
		return "hostname"
	case "source", "target":
		if _, err := netip.ParseAddr(value); err == nil {
			return "ip"
		}
		if task == "impact" {
			return "hostname"
		}
		return "mac"
	default:
		return field
	}
}

func workflowOperands(in input) ([]string, error) {
	task := property(in, "task")
	if err := workflowPaging(in); err != nil {
		return nil, err
	}
	if in["context_ref"] != nil {
		return nil, nil
	}
	switch task {
	case "":
		return nil, ncli.WithIssue(fmt.Errorf("%w: 请用 --task 开始新任务，或用 --context-ref 续查原任务", ncli.ErrUsage), "task", "required")
	case "status", "locate", "path", "impact", "peers", "gateway":
	default:
		return nil, ncli.WithIssue(fmt.Errorf("%w: --task 可选 status、locate、path、impact、peers 或 gateway", ncli.ErrUsage), "task", "invalid_value")
	}
	for _, key := range []string{"vrf", "vlan", "vni", "access_cursor"} {
		if in[key] != nil && !workflowField(task, key) {
			return nil, ncli.WithIssue(fmt.Errorf("%w: %s 任务不接受 %s。请用 netops evidence fabric.workflow --task %s --help 查看本任务参数", ncli.ErrUsage, task, flagNames([]string{key}), task), key, "constraint")
		}
	}
	var extra []string
	for _, field := range []string{"source", "target"} {
		raw, ref := in[field] != nil, in[field+"_id"] != nil
		needed := task == "path" || field == "target" && (task == "locate" || task == "impact")
		switch {
		case !needed && (raw || ref):
			return nil, ncli.WithIssue(fmt.Errorf("%w: 本任务不接受 --%s 或 --%s-id", ncli.ErrUsage, field, field), field, "constraint")
		case raw && ref:
			return nil, ncli.WithIssue(fmt.Errorf("%w: --%s 与 --%s-id 只能选一种", ncli.ErrUsage, field, field), field, "constraint")
		case needed && !raw && !ref:
			extra = append(extra, field)
		case raw && task != "impact":
			if _, err := endpointAddress(field, property(in, field)); err != nil {
				return nil, err
			}
		}
	}
	if in["source_id"] != nil || in["target_id"] != nil || in["cursor"] != nil || in["access_cursor"] != nil || in["refresh_cursor"] != nil || in["previous_collection_id"] != nil {
		extra = append(extra, "collection_id")
	}
	return extra, nil
}

func workflowPaging(in input) error {
	count := 0
	for _, key := range []string{"cursor", "refresh_cursor", "access_cursor"} {
		if in[key] != nil {
			count++
		}
	}
	if in["recheck"] == true && (in["context_ref"] == nil || count != 0) {
		return ncli.WithIssue(ncli.ErrUsage, "recheck", "constraint")
	}
	if count > 1 {
		return ncli.WithIssue(fmt.Errorf("%w: 一次只翻一份清单。--cursor、--refresh-cursor 和 --access-cursor 只能选一种", ncli.ErrUsage), "cursor", "constraint")
	}
	if in["context_ref"] != nil {
		for _, key := range []string{"task", "source", "target", "source_id", "target_id", "region", "collection_id", "previous_collection_id", "vrf", "vni", "vlan", "limit"} {
			if in[key] != nil {
				return ncli.WithIssue(fmt.Errorf("%w: --context-ref 已固定任务、对象、范围和批次。请移除 %s，或去掉 --context-ref 开始新任务", ncli.ErrUsage, flagNames([]string{key})), key, "constraint")
			}
		}
	}
	return nil
}

func workflowField(task, key string) bool {
	if task == "" {
		return true
	}
	switch key {
	case "source", "source_id":
		return task == "path"
	case "target", "target_id":
		return task == "path" || task == "impact" || task == "locate"
	case "vrf", "vni", "vlan":
		return task == "locate" || task == "path" || task == "gateway"
	case "access_cursor":
		return task == "impact"
	}
	return true
}

func workflowHelp(b *strings.Builder, task string) {
	b.WriteString("新查用 --task，确认对象后可用 --context-ref 续查原任务。续查时保持相同环境和字段授权，无需重复指定任务、对象和批次。\n")
	var example string
	switch task {
	case "impact":
		example = "impact --target leaf-01 --allow-field hostname"
	case "locate":
		example = "locate --target 192.0.2.1 --allow-field ip"
	case "path":
		example = "path --source 192.0.2.1 --target 192.0.2.2 --allow-field ip"
	case "status", "gateway", "peers":
		example = task
	default:
		task = ""
		example = "status"
		b.WriteString("任务  status 总览  locate 定位  path 路径  impact 维护影响  peers 邻居  gateway 网关\n")
		b.WriteString("定位和维护需 --target，路径需 --source 与 --target。指定 --task 后加 --help 可查看对应示例。\n")
	}
	if workflowField(task, "target") {
		b.WriteString("原值按需授权，IP 用 --allow-field ip。")
		if task != "impact" {
			b.WriteString("MAC 用 --allow-field mac。")
		}
		if task == "impact" || task == "" {
			b.WriteString("设备名用 --allow-field hostname。")
		}
		b.WriteString("也可在固定批次用相应对象引用代替原值。\n")
	}
	fmt.Fprintf(b, "示例  netops evidence fabric.workflow --task %s\n", example)
	if task == "" || task == "impact" {
		b.WriteString("检修清单续页  netops evidence fabric.workflow --context-ref REF --access-cursor CURSOR\n")
	}
	b.WriteString("翻页时一次只传一个游标。未取得续查引用时，保留原任务参数并指定 --collection-id。\n")
}
