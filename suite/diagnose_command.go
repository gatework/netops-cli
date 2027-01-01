package suite

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/inspect"
)

func diagnoseOperation() operator.Operation {
	props := input{"environment": environmentInput()}
	scopeSchema(props)
	for _, key := range []string{"to", "src-vrf", "dst-vrf"} {
		props[key] = input{"type": "string", "minLength": 1, "maxLength": 128}
	}
	props["target"] = input{"type": "string", "minLength": 1, "maxLength": 128, "description": "一个终端 IP 或完整 MAC"}
	props["account"] = input{"type": "string", "minLength": 1, "maxLength": 128, "description": "仅在获得敏感读取授权时按完整无线账号精确查找，与 target 二选一。账号不进入报告"}
	props["since"] = input{"type": "string", "minLength": 1, "maxLength": 64, "description": "只查已保存的无线接入与上联回执。起点含在内，填带时区的 RFC3339 或相对结束时间的时长（如 30m），最长 24h。不可与 collection 或路径参数同用"}
	props["until"] = input{"type": "string", "minLength": 1, "maxLength": 64, "description": "需提供 since。结束时间不含在内，填带时区的 RFC3339，默认当前时间"}
	props["symptom"] = input{"type": "string", "enum": symptoms, "description": "auto 自动，slow 慢，connect 连接失败，disconnect 频繁掉线，roam 漫游异常，address 地址异常，unreachable 目标不可达，需提供 to"}
	props["policy-snapshot"] = input{"type": "string", "pattern": "^[a-f0-9]{64}$", "description": "可选的固定物理防火墙配置快照。须与 service 一起提供，按源到目的 IPv4 单独离线核对"}
	props["service"] = input{"type": "string", "pattern": "^(tcp|udp)/[1-9][0-9]{0,4}$", "description": "配合 policy-snapshot 指定单个目的服务，如 tcp/443"}
	for _, key := range []string{"select", "exclude", "collection"} {
		props[key] = input{"type": "array", "minItems": 1, "items": input{"type": "string", "minLength": 1}, "maxItems": 256}
	}
	return operator.Operation{
		ID: "netops.diagnose", Route: []string{"netops", "diagnose"}, Usage: "netops diagnose [TARGET] [--symptom TYPE]", Effect: "read",
		Description:  "按终端报障现象离线核对无线接入、授权 VLAN、交换机、基线和可选路径。区分事实、已排除项、候选原因和待核实项",
		InputSchema:  input{"type": "object", "properties": props, "additionalProperties": false},
		OutputSchema: taskSchema(operator.ResultSchemaFor[Diagnosis]()),
		Invoke:       invokeDiagnosis,
	}.WithResultVersions(2)
}

func invokeDiagnosis(ctx context.Context, in input) (input, error) {
	if err := validateQueryScope(in); err != nil {
		return nil, err
	}
	req := DiagnoseRequest{
		Environment: property(in, "environment"), Target: property(in, "target"), To: property(in, "to"),
		SourceVRF: property(in, "src-vrf"), DestinationVRF: property(in, "dst-vrf"),
		Since: property(in, "since"), Until: property(in, "until"),
		Account: property(in, "account"), Symptom: property(in, "symptom"),
		PolicySnapshot: property(in, "policy-snapshot"), Service: property(in, "service"),
	}
	if err := req.SrcScope.decode(in, "src"); err != nil {
		return nil, err
	}
	if err := req.DstScope.decode(in, "dst"); err != nil {
		return nil, err
	}
	var err error
	for k, v := range map[string]*[]string{"select": &req.Select, "exclude": &req.Exclude, "collection": &req.Collections} {
		if *v, err = conditions(in[k]); err != nil {
			return nil, err
		}
	}
	d, err := Diagnose(ctx, req)
	if err != nil {
		return nil, err
	}
	return d.document(req), nil
}

func (d *Diagnosis) document(req DiagnoseRequest) input {
	t := newOutcome("diagnose")
	t.schema = diagnosisSchema
	t.status = d.Status
	t.evidence = d.Evidence
	for _, gap := range d.Gaps {
		t.gap(gap)
	}
	if d.Window == nil && len(d.Previews) == 0 && len(req.Collections) == 0 && d.uncertainControllers() {
		d.suggestCoverage(t)
	} else if len(d.Previews) == 0 && len(req.Collections) == 0 && len(req.Select) > 0 && req.refreshableScope() && !d.needsHistory() {
		req.Environment = d.Environment
		for _, mod := range d.refreshDomains() {
			if mod == "wireless" && d.wirelessTicket() {
				t.suggest("wireless.collect.preview", req.Environment, req.collectionArguments(mod))
				continue
			}
			if mod == "swtele" {
				t.suggest("swtele.collect", req.Environment, req.collectionArguments(mod))
				continue
			}
			if op, err := lookup(followUpOperations(), diagnosticAction(mod)); err == nil && op.Effect == "collect" {
				t.addAction(op, req.collectionArguments(mod))
			}
		}
	}
	doc := t.document()
	doc["result"] = *d
	return doc
}

// A collector accepts inventory filters only. Dropping per-endpoint region
// restrictions would broaden the requested scope.
func (req DiagnoseRequest) refreshableScope() bool {
	return !req.hasWindow() && req.SrcScope.Region == "" && req.DstScope.Region == ""
}

func collectionScope(req *DiagnoseRequest, collect, all bool) error {
	switch {
	case all && (!collect || len(req.Select) > 0):
		return ncli.WithIssue(ncli.ErrUsage, "all", "constraint")
	case collect && req.hasWindow():
		return ncli.WithIssue(fmt.Errorf("%w: 报障时段只查历史记录，不能同时补采", ncli.ErrUsage), "collect", "constraint")
	case collect && len(req.Collections) > 0:
		return ncli.WithIssue(fmt.Errorf("%w: 固定采集不能同时补采", ncli.ErrUsage), "collection", "constraint")
	case collect && !req.refreshableScope():
		return ncli.WithIssue(fmt.Errorf("%w: 端点区域不能直接转换为设备范围，请单独指定设备补采", ncli.ErrUsage), "collect", "constraint")
	case collect && !all && len(req.Select) == 0:
		return ncli.WithIssue(fmt.Errorf("%w: 补采须指定 --select 或 --all", ncli.ErrUsage), "select", "required")
	case all:
		req.Select = allManagementAddresses()
	}
	return nil
}

func diagnoseCommand(program string) *cobra.Command {
	var req DiagnoseRequest
	var collect, all bool
	cmd := &cobra.Command{Use: "diagnose [IP或MAC]", Short: "按报障现象诊断终端接入、认证、基线和转发路径", GroupID: "network", Args: cobra.MaximumNArgs(1),
		Example: `  netops diagnose 192.0.2.10
  netops diagnose 192.0.2.10 --symptom slow
  netops diagnose 192.0.2.10 --symptom disconnect --since 30m
  netops diagnose 192.0.2.10 --symptom roam --since 2026-01-05T09:00:00+08:00 --until 2026-01-05T10:00:00+08:00
  netops diagnose --account demo-user --symptom connect
  netops diagnose 192.0.2.10 --to 203.0.113.8
  netops diagnose 192.0.2.10 --collection swtele=ID --collection wireless=ID
  netops diagnose 192.0.2.10 --collect --select site=hq`,
		RunE: func(c *cobra.Command, args []string) error {
			if err := validateQueryFlags(c); err != nil {
				return err
			}
			if len(args) == 1 {
				req.Target = args[0]
			}
			if c.Flags().Changed("account") && req.Account == "" {
				return ncli.WithIssue(fmt.Errorf("%w: 请提供完整无线账号", ncli.ErrUsage), "account", "required")
			}
			for _, flag := range []string{"since", "until"} {
				if c.Flags().Changed(flag) && c.Flags().Lookup(flag).Value.String() == "" {
					return ncli.WithIssue(fmt.Errorf("%w: --%s 需要填写时间", ncli.ErrUsage, flag), flag, "required")
				}
			}
			req.Environment, _ = c.Flags().GetString("environment")
			if err := collectionScope(&req, collect, all); err != nil {
				return err
			}
			return runDiagnosis(c, req, program, collect)
		}}
	f := cmd.Flags()
	f.StringVar(&req.Account, "account", "", "按完整无线账号精确查找，与 IP 或 MAC 二选一，账号不写入报告")
	f.StringVar(&req.Since, "since", "", "报障起点（含），用 30m、2h 或带时区的 RFC3339，最长 24h，只查无线接入与上联历史")
	f.StringVar(&req.Until, "until", "", "报障终点（不含），带时区的 RFC3339，默认现在，需配合 --since")
	f.StringVar(&req.Symptom, "symptom", "auto", "auto 自动，slow 慢，connect 连接失败，disconnect 频繁掉线，roam 漫游异常，address 地址异常，unreachable 目标不可达")
	f.StringVar(&req.To, "to", "", "目的 IP 或 MAC，增加路径核查")
	f.StringVar(&req.PolicySnapshot, "policy-snapshot", "", "选定防火墙配置快照摘要，配合 --service 离线复核")
	f.StringVar(&req.Service, "service", "", "从源到目的 IPv4 的单项服务，如 tcp/443，需指定 --policy-snapshot")
	req.SrcScope.bind(cmd, "src")
	req.DstScope.bind(cmd, "dst")
	f.StringVar(&req.SourceVRF, "src-vrf", "", "源路由实例")
	f.StringVar(&req.DestinationVRF, "dst-vrf", "", "目的路由实例")
	f.StringArrayVar(&req.Collections, "collection", nil, "固定 模块=采集ID，可重复，仅查询指定批次")
	f.StringArrayVar(&req.Select, "select", nil, "限定设备范围，可重复")
	f.StringArrayVar(&req.Exclude, "exclude", nil, "排除设备，可重复")
	f.BoolVar(&all, "all", false, "补采整个环境，可用 --exclude 排除设备")
	f.BoolVar(&collect, "collect", false, "只读补采有证据缺口的来源并生成新批次")
	ncli.SetResultSchema(cmd, diagnosisSchema)
	cmd.AddCommand(endpointCommand())
	return cmd
}

func runDiagnosis(c *cobra.Command, req DiagnoseRequest, program string, collect bool) error {
	ctx := operator.WithDiagnosisAccess(c.Context(), operator.DiagnosisAccess{Account: true, AddressRegistration: true, PolicySnapshot: true, StationHistory: true})
	d, err := Diagnose(ctx, req)
	if err != nil {
		return err
	}
	prior := d
	refresh := collect && len(prior.refreshDomains()) != 0
	if refresh {
		d, err = guardedRefresh(ctx, req, d)
		if err != nil {
			return err
		}
	}
	doc := d.document(req)
	if refresh {
		doc["previous_result"] = prior
	}
	if machine(c) {
		err = writeOperation(c, doc)
	} else {
		if refresh {
			c.Println("补采前的批次")
			for _, r := range prior.Collections {
				c.Println(term.SingleLine("  --collection " + r.Module + "=" + r.ID))
			}
			if len(d.Previews) == 0 {
				c.Println("补采后的诊断")
			}
		}
		err = d.render(c.OutOrStdout(), req, program)
	}
	if err != nil {
		return err
	}
	return reportedStatus(doc)
}

func (d *Diagnosis) render(w io.Writer, req DiagnoseRequest, program string) error {
	out := dutyOutput{program: program}
	line := func(format string, values ...any) {
		out.WriteString(term.SingleLine(fmt.Sprintf(format, values...)))
		out.WriteByte('\n')
	}
	current := len(req.Collections) == 0 && d.Window == nil
	mode := "本地观测"
	if d.Window != nil {
		mode = "报障时段"
	} else if !current {
		mode = "历史回放"
	}
	target := cmp.Or(d.Target, "账号待定位")
	if d.To != "" {
		target += " → " + d.To
	}
	line("接入诊断  %s  环境 %s  %s  %s  待核实 %d 项", target, d.Environment, mode, diagnosisStatus(d.Status), len(d.Gaps))
	d.renderSummary(line)
	if d.Window == nil && slices.Contains(d.Gaps, "wireless.uplink_unverified") {
		line("上联待核实  交换机端口尚不能确认是该 AP 的上联。")
	}
	if slices.Contains(d.Gaps, "wireless.multiple_associations") || slices.Contains(d.Gaps, "wireless.ambiguous_association") {
		line("发现多条关联候选，暂不指定唯一接入点。")
	}
	d.renderObservations(line)
	if d.Window == nil {
		d.wirelessHint(&out, req)
	}
	d.renderGaps(line)
	if len(d.Previews) > 0 {
		line("预检未通过，未连接任何设备。可缩小选择范围，或经授权预览分批任务")
		for _, p := range d.Previews {
			line("  /mcp/%s  %s  目标 %d  上限 %d  %s", p.Module, p.Tool, p.Targets, p.Limit, p.Reason)
		}
	} else if current && !d.needsHistory() && !d.uncertainControllers() && req.refreshableScope() && len(d.refreshDomains()) > 0 {
		line("建议补采  %s", strings.Join(d.refreshDomains(), ", "))
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func (d *Diagnosis) renderGaps(line func(string, ...any)) {
	// A window without verified samples already leads with the reason
	// and the next step. Keep machine codes in the structured document.
	if d.Window != nil && d.Window.Samples == 0 {
		return
	}
	for _, gap := range d.Gaps {
		if d.Window != nil {
			line("待核实  %s", explainGap(gap))
		} else {
			line("待核实  %s（%s）", explainGap(gap), gap)
		}
	}
}

func (d *Diagnosis) renderObservations(line func(string, ...any)) {
	for _, r := range d.Collections {
		if d.Window != nil && r.Module == "wireless" {
			continue
		}
		if r.Finished.IsZero() {
			line("  %s  批次 %s  完成时间待核实", r.Module, r.ID)
		} else {
			line("  %s  批次 %s  完成于 %s", r.Module, r.ID, r.Finished.Format(time.RFC3339))
		}
	}
	for _, s := range slices.SortedStableFunc(slices.Values(d.Steps), compareDiagnosisLayer) {
		if d.Window != nil && s.Module == "wireless" && s.Code == "window_session_observed" {
			// The summary already includes the session command time and VLANs.
			continue
		}
		fields := []string{s.Device, s.MAC, s.AP, s.Interface, s.VRF, s.Branch, s.NextHop}
		if !s.ObservedAt.IsZero() {
			fields = append(fields, s.ObservedAt.Format(time.RFC3339))
		}
		info := strings.Join(strings.Fields(strings.Join(fields, " ")), " ")
		if s.VLAN > 0 {
			info += fmt.Sprintf(" VLAN %d", s.VLAN)
		}
		if s.AuthorizedVLAN > 0 {
			info += fmt.Sprintf(" 授权 VLAN %d", s.AuthorizedVLAN)
		}
		kind, basis, code := diagnosisLabels(s)
		line("%s  %s  %s  %s  %s", s.Module, kind, basis, code, strings.TrimSpace(info))
	}
}

func diagnosisStatus(status string) string {
	switch status {
	case "ok":
		return "未发现规则异常"
	case "partial":
		return "证据不全"
	case "findings":
		return "发现异常线索"
	}
	return status
}

// Preserve path branch order and leave the published diagnostic steps intact.
func compareDiagnosisLayer(a, b DiagnosticStep) int {
	rank := func(s DiagnosticStep) int {
		if s.Module != "wireless" || s.Branch != "" {
			return 6
		}
		if s.Code == "station" {
			return 0
		}
		switch s.Kind {
		case "authorization", "auth":
			return 1
		case "address":
			return 2
		case "radio":
			return 3
		case "association":
			return 4
		default:
			return 5
		}
	}
	return cmp.Compare(rank(a), rank(b))
}

func shortController(key string) string {
	return term.SingleLine(key[:min(len(key), 12)])
}

func diagnosisLabels(s DiagnosticStep) (kind, basis, code string) {
	kind = cmp.Or(map[string]string{
		"association": "无线关联", "authorization": "会话授权", "auth": "认证", "address": "地址", "radio": "射频", "control": "接入控制", "ap": "接入点",
		"access": "交换机接入", "ap_uplink": "AP 上联", "device_policy": "设备基线", "address_registration": "地址登记",
	}[s.Kind], s.Kind)
	basis = cmp.Or(map[string]string{"observed": "观测", "inferred": "推断", "missing": "缺证"}[s.Basis], s.Basis)
	code = s.Code
	if s.Module == "wireless" {
		code = cmp.Or(map[string]string{
			"authorized_vlan": "授权 VLAN", "vlan_conflict": "VLAN 不一致", "randomized_mac": "本地管理 MAC",
			"signal_unknown": "缺少有效信号值", "access": "接入方式", "signal": "信号强度", "quality": "链路质量", "coverage_gap": "覆盖不足",
			"ping_pong": "乒乓漫游", "sticky": "疑似粘滞", "no_session": "缺少认证会话", "no_ipv4": "无 IPv4 地址", "track_sparse": "轨迹不足",
		}[s.Code], s.Code)
		if s.Code == "station" && s.DeviceKey != "" {
			code = "AC " + shortController(s.DeviceKey)
		}
	}
	return kind, basis, code
}

func (d *Diagnosis) wirelessHint(out *dutyOutput, req DiagnoseRequest) {
	if len(req.Collections) == 0 && d.uncertainControllers() {
		for _, key := range d.coverageTargets() {
			out.hint("核对 AC 覆盖", []string{"wireless", "coverage", "--environment", d.Environment, "--device-key", key})
		}
		return
	}
	if d.needsHistory() && !d.byAccount && len(req.Collections) == 0 && req.To == "" && req.SourceVRF == "" {
		args := []string{"diagnose", d.Target, "--symptom", d.Symptom, "--environment", d.Environment, "--since", "30m"}
		for _, v := range req.Select {
			args = append(args, "--select", v)
		}
		for _, v := range req.Exclude {
			args = append(args, "--exclude", v)
		}
		out.hint("若发生在最近 30 分钟", args)
		return
	}
	for _, r := range d.Collections {
		if r.Module != "wireless" || inspect.ValidateQuery("client.diagnose", inspect.Query{Target: d.Target, CollectionID: r.ID}) != nil {
			continue
		}
		args := []string{"wireless", "inspect", "client", "diagnose", "--target", d.Target, "--environment", d.Environment, "--collection-id", r.ID}
		for _, v := range req.Select {
			args = append(args, "--select", v)
		}
		for _, v := range req.Exclude {
			args = append(args, "--exclude", v)
		}
		seen := map[string]bool{}
		if slices.Contains(d.Gaps, "wireless.multiple_associations") {
			for _, s := range d.Steps {
				if s.Module != "wireless" || s.Kind != "association" || s.Code != "station" || s.Collection != r.ID || s.DeviceKey == "" || seen[s.DeviceKey] {
					continue
				}
				seen[s.DeviceKey] = true
				out.hint("复核候选 AC "+shortController(s.DeviceKey), append(args, "--device-key", s.DeviceKey))
			}
		}
		if len(seen) == 0 {
			out.hint("查看同批无线诊断", args)
		}
		return
	}
}

func explainGap(gap string) string {
	_, code, ok := strings.Cut(gap, ".")
	if !ok {
		code = gap
	}
	if detail := ticketGap(gap); detail != "" {
		return detail
	}
	if strings.HasPrefix(code, "missing_") {
		return "采集缺少该类观测"
	}
	switch code {
	case "environment_missing":
		return "当前环境没有本地观测库，请核对环境与采集记录"
	case "no_published_location":
		return "所选范围没有匹配的位置记录，不能据此判定离线"
	case "scope_ambiguous":
		return "命中多个转发范围，请按区域、VRF 和 VNI 选择候选"
	case "mac_binding_conflict":
		return "同一地址对应多个 MAC，请核对观测时间和转发范围"
	case "forwarding_evidence_missing":
		return "缺少同批次的 MAC 转发记录，无法确定接入口"
	case "observation_unverified", "assessment_scope_unverified", "identity_conflict":
		return "设备身份或授权范围无法核实，相关记录未用于判断"
	case "station_unverified", "incomplete_controller_scope", "client_coverage_incomplete":
		return "终端关联或控制器覆盖不完整，不能确定唯一接入点"
	case "rssi_unknown", "serving_radio_missing":
		return "缺少信号值或服务射频信息，无法确认无线质量"
	}
	return explainGapCode(code)
}

func explainGapCode(code string) string {
	switch code {
	case "no_endpoint_evidence":
		return "没有能与目标对应的观测，请核对地址和设备范围，不能据此判定离线"
	case "region_attachment_unverified":
		return "接入设备的历史区域与所查终端不一致，请核对批次、设备迁移记录和区域"
	case "region_collection_unavailable":
		return "没有同时覆盖指定区域和设备范围的单批次，请核对两端区域、设备筛选条件和批次范围"
	case "snapshot_denied":
		return "指定快照拒绝该方向及服务，请先确认流量实际经过该防火墙，再核对生效版本"
	case "snapshot_unconfirmed":
		return "指定策略快照不足以判断，请复核设备范围、地址归属、方向和端口"
	case "member_or_time_unverified":
		return "两份观测未能核对为同一设备和时段，请比对设备标识及五分钟内的采集记录"
	case "endpoint_identity_unverified":
		return "两份观测未能核对为同一终端，请在对应转发域核实 MAC"
	case "member_identity_unverified":
		return "未匹配到唯一交换机，请核对管理地址、设备标识和采集批次"
	case "collection_unavailable":
		return "所选范围内没有这个批次，请核对环境和采集 ID"
	case "unsupported_capability":
		return "所选设备不支持请求的采集能力，请先核对平台和驱动"
	case "collection_failed":
		return "本轮补采失败或不完整，未用旧成功结果替代"
	case "stale_evidence":
		return "观测超过环境配置的有效期，不能代表当前状态"
	}
	return explainAccessGap(code)
}

func explainAccessGap(code string) string {
	switch code {
	case "no_association":
		return "所选控制器未发现该终端，不能据此判定离线"
	case "multiple_associations", "ambiguous_association", "endpoint_ambiguous":
		return "存在多个候选，请缩小控制器或交换机范围"
	case "ambiguous_authorization", "conflicting_authorization":
		return "存在多个认证回执或身份信息冲突，不能确认授权 VLAN"
	case "authorization_time_unverified":
		return "认证回执时间缺失或与终端观测不在同一时间窗口"
	case "authorization_unobserved", "authorization_unverified":
		return "缺少与终端、接入点和时间匹配的认证回执"
	case "vlan_conflict":
		return "控制器记录的 VLAN 与授权 VLAN 不一致，请核对接入策略"
	case "endpoint_identity_conflict":
		return "同一地址对应的无线终端和交换机 MAC 不一致，接入口基线不能归给该终端"
	case "uplink_unverified":
		return "缺少同时匹配的终端 MAC、VLAN、AP 邻居或时间证据"
	case "unbound_endpoint":
		return "没有唯一的接入设备可用于关联基线"
	case "time_unverified":
		return "观测时间缺失、晚于当前时间，或时差超过配置有效期"
	case "runtime_time_skew":
		return "跨域运行观测时差超过 5 分钟，请补采相关域"
	case "mixed_collection":
		return "同一域出现多个采集批次，请按单一批次重新核实"
	case "invalid_configuration":
		return "配置为空或编码无效，无法核实基线结论"
	case "policy_excluded":
		return "相关检查均已停用、豁免、不适用或平台不支持，请核对策略和平台能力"
	case "assessment_unavailable":
		return "部分对象缺少已保存的检查结果"
	case "coverage_incomplete":
		return "缺少同设备、同对象的基线评估明细"
	case "port_unverified", "attachment_unverified", "endpoint_unconfirmed":
		return "转发表不足以证明唯一的有效接入口"
	case "forwarding_unconfirmed", "forwarding_evidence_unavailable":
		return "缺少完整的转发证据，无法确认端到端路径"
	}
	return "该项证据不完整，请核对原批次的采集回执"
}
