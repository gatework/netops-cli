package suite

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/term"
)

func endpointAdvice(code string) string {
	switch code {
	case "align_runtime_clocks":
		return "按同一时段复核运行态，跨域观测跨度不能超过 5 分钟"
	case "check_incident_window":
		return "核对事发时区、采样覆盖与保留期限，缩短窗口或固定原批次"
	case "clarify_scope":
		return "核对重复地址或冲突分支，按站点、VRF、VLAN 或 Fabric 区域缩小范围"
	case "verify_endpoint":
		return "核对终端 IP 或 MAC、站点及对应采集批次"
	case "review_address":
		return "核对终端 IPv4、DHCP 租约、用户 VLAN 和中继，排除地址冲突"
	case "review_radio":
		return "核对该终端的信号强度、速率及同一 AP 的信道利用率"
	case "review_access_fault":
		return "复核异常接口、授权 VLAN 和网关运行记录"
	case "review_configuration":
		return "复核对应设备、接口及租户的配置差异，核对 SVI 和网关地址"
	case "confirm_gateway":
		return "从终端核实默认路由，使用 --gateway 指定预期地址"
	case "verify_forwarding":
		return "核对无线用户实际转发模式及用户 VLAN"
	}
	return "取得同一终端、同一业务的独立访问结果"
}

func endpointGap(code string) string {
	_, key, ok := strings.Cut(code, ".")
	if !ok {
		key = code
	}
	switch key {
	case "no_endpoint_evidence":
		return "缺少可核验的终端接入证据"
	case "no_incident_evidence":
		return "事发时段缺少可核验观测"
	case "ambiguous_window_match":
		return "多个批次距观测时间相同，已分开显示，请核对原批次"
	case "outside_window":
		return "该记录不完整落在事发时段内"
	case "address_reassigned":
		return "同一地址在两次观测中对应不同 MAC，请分别核对"
	case "dependency_unverified":
		return "缺少同一终端、接口或同时段的关联证据"
	case "learning_truncated":
		return "仅列前八组学习记录，请按区域或租户缩小范围"
	case "learning_incomplete":
		return "Fabric 学习表覆盖不全，不能推断唯一位置"
	case "gateway_unobserved":
		return "没有能与目标网络对应的三层接口"
	case "requested_gateway_unverified":
		return "现有证据无法核实指定网关"
	case "client_default_route_unverified":
		return "未取得终端默认路由，网关仅为候选"
	case "ambiguous_network":
		return "多个网络范围匹配，不能合并"
	case "controller_forwarding":
		return "用户流量由控制器集中转发，不能沿 AP 物理上联推断用户路径"
	case "vlan_scope_conflict":
		return "观测 VLAN 与查询范围或另一条接入观测冲突"
	case "forwarding_mode_unverified":
		return "无线用户转发模式待核"
	case "window_truncated", "gateway_candidates_truncated", "observations_truncated":
		return "证据超过单次展示范围，请缩小查询条件"
	case "gateway_runtime_unverified":
		return "缺少可核实的网关运行态"
	}
	return explainGap(code)
}

func learningStatus(status string) string {
	switch status {
	case "conflict":
		return "学习记录冲突"
	case "ambiguous":
		return "归属不唯一"
	case "local":
		return "本地学习"
	case "remote_only":
		return "仅远端学习"
	default:
		return "证据不足"
	}
}

func renderEndpoint(w io.Writer, r endpointReport) error {
	var b strings.Builder
	line := func(format string, v ...any) {
		b.WriteString(term.SingleLine(fmt.Sprintf(format, v...)))
		b.WriteByte('\n')
	}
	line("终端诊断  %s  ·  %s  ·  业务未验证", r.Target, r.Environment)
	if v := r.Verification; v != nil {
		status := map[string]string{"matched": "与原记录一致", "changed": "证据或结论已变化，请核对原记录", "unavailable": "原批次不完整，无法复验", "rules_changed": "判定规则已变化，无法确认一致"}[v.Status]
		mode := map[string]string{"incident": "事发观测", "current": "原查询观测"}[v.Mode]
		line("复验  %s  ·  %s", mode, status)
		line("原查询时点  %s  ·  复验仅针对原查询，不能代表当前状态", v.AsOf.Format(time.RFC3339Nano))
	}
	if r.Gateway != "" {
		line("预期网关  %s", r.Gateway)
	}
	if !r.From.IsZero() {
		line("事发时段  [%s, %s)", r.From.Format(time.RFC3339Nano), r.Until.Format(time.RFC3339Nano))
		if len(r.Incident) > 0 {
			r.showIncident(line)
		}
	}
	if r.Current != nil {
		r.showSample(line, "当前", *r.Current)
	}
	if r.Replay != nil {
		r.showSample(line, "固定批次回放", *r.Replay)
	}
	if len(r.Handoffs) > 0 {
		line("使用 --json 查看完整证据和批次号，按 handoffs 对应的 next_actions 复制复验命令")
	} else {
		line("完整证据、批次号及下钻操作  --json")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

type endpointLine func(string, ...any)

func (r *endpointReport) showIncident(line endpointLine) {
	indices := make([]int, len(r.Incident))
	var anomalies, changes, unknown int
	for i, s := range r.Incident {
		indices[i] = i
		if s.Runtime == "anomaly" || s.Configuration == "anomaly" {
			anomalies++
		}
		if s.Comparison != nil {
			switch s.Comparison.Status {
			case "changed":
				changes++
			case "incomparable":
				unknown++
			}
		}
	}
	line("事发观测  %d 组  ·  异常 %d 组  ·  与当前相比接入变化 %d 组  ·  无法比较 %d 组  ·  不据此判定恢复", len(indices), anomalies, changes, unknown)
	slices.SortStableFunc(indices, func(a, b int) int { return compareIncidentPriority(r.Incident[a], r.Incident[b]) })
	for _, i := range indices[:min(2, len(indices))] {
		r.showSample(line, fmt.Sprintf("事发观测 第 %d 组", i+1), r.Incident[i])
	}
	if len(indices) > 2 {
		line("另有 %d 组事发观测，请用 --json 查看", len(indices)-2)
	}
}

func (c *endpointComparison) show(line endpointLine) {
	switch c.Status {
	case "changed":
		for _, change := range c.Changes {
			label := map[string]string{"port": "端口", "ap": "关联 AP", "vlan": "用户 VLAN"}[change.Field]
			a, b := change.Before, change.After
			before, after := a.Value, b.Value
			if a.DeviceKey != b.DeviceKey {
				before, after = a.DeviceKey+" "+before, b.DeviceKey+" "+after
			}
			line("  接入变化  %s  %s → %s", label, before, after)
		}
		if c.Reason != "" {
			line("  其他接入信息不全，仅列可比项")
		}
	case "unchanged":
		line("  可比接入信息一致，业务恢复仍需独立验证")
	case "incomparable":
		reason := map[string]string{
			"attachment_unverified": "缺少可核验的终端身份或接入证据",
			"attachment_ambiguous":  "接入范围、身份或时序存在冲突",
			"attachment_incomplete": "接入维度缺测或控制器、VRF 不可比",
			"no_later_observation":  "缺少独立且更晚的观测",
			"address_reassigned":    "同一地址对应不同 MAC，不能合并两次观测",
		}[c.Reason]
		line("  不能比较  %s", reason)
	}
}

func (r *endpointReport) showSample(line endpointLine, title string, s endpointSample) {
	verdict := func(v string) string {
		switch v {
		case "anomaly":
			return "发现异常"
		case "observed":
			return "有观测"
		default:
			return "待核"
		}
	}
	line("%s  配置%s  运行%s  ·  %d 批  %d 项缺口", title, verdict(s.Configuration), verdict(s.Runtime), len(s.Collections), len(s.Gaps))
	if s.Comparison != nil {
		s.Comparison.show(line)
	}
	line("  下一步  %s", r.advice(s.Next))
	facts := rankedFacts(s.Observations)
	for _, f := range facts[:min(6, len(facts))] {
		showEndpointFact(line, f)
	}
	if len(facts) > 6 {
		line("  另有 %d 条观测，请用 --json 查看", len(facts)-6)
	}
	for _, item := range s.FabricLearning {
		line("  Fabric 学习记录  %s / VRF %s / VLAN %d / VNI %d  本地 %d、远端 %d、对端学习 %d  ·  %s  ·  批次 %s", item.Region, item.VRF, item.VLAN, item.VNI, item.Local, item.Remote, item.Peer, learningStatus(item.Status), item.Collection)
	}
	if len(s.FabricLearning) > 0 {
		line("  仅作定位线索，请在同批次、同范围复核 fabric locate，接入端口与业务仍需独立取证")
	}
	showGateways(line, s)
	showGaps(line, s)
	if s.External != nil && r.Replay == nil && r.Verification == nil {
		r.showExternal(line, s.External, strings.HasPrefix(title, "事发观测"))
	}
}

func (r *endpointReport) advice(step string) string {
	if v := r.Verification; v != nil {
		switch v.Status {
		case "unavailable":
			return "核对原环境、批次保留情况和访问授权，不用新批次代替"
		case "changed", "rules_changed":
			return "分别核对原记录、规则版本和证据差异，再决定是否重新诊断"
		}
	}
	if step == "confirm_gateway" && r.Gateway != "" {
		return "核对终端实际默认路由及访问结果，网关地址匹配不能证明可达"
	}
	return endpointAdvice(step)
}

func showGateways(line endpointLine, s endpointSample) {
	gateways := rankedRows(s.Gateways, gatewayPriority)
	for _, g := range gateways[:min(len(gateways), 3)] {
		address := g.Address
		if address == "" {
			address = "地址待核"
		}
		marker := ""
		if g.Requested {
			marker = "与指定地址一致"
		}
		mode := map[string]string{"svi": "SVI", "l3_interface": "三层接口", "anycast": "Anycast", "vrrp": "VRRP", "hsrp": "HSRP"}[g.Mode]
		fields := []string{address, g.Region, g.VRF, g.Interface, mode}
		if gatewayPriority(g) < 2 {
			fields = append(fields, g.DeviceKey, g.Reason)
			if !g.ObservedAt.IsZero() {
				fields = append(fields, g.ObservedAt.Format(time.RFC3339))
			}
		}
		if g.VLAN != 0 {
			fields = append(fields, fmt.Sprintf("VLAN %d", g.VLAN))
		}
		if g.Configuration != "" {
			fields = append(fields, "配置 "+g.Configuration, "SVI "+g.SVI, "VNI "+g.VNIState)
		}
		line("  网关候选  %s  %s", strings.Join(strings.Fields(strings.Join(fields, " ")), " "), marker)
	}
	if len(gateways) > 3 {
		line("  另有 %d 个网关候选，请用 --json 查看", len(gateways)-3)
	}
}

func showGaps(line endpointLine, s endpointSample) {
	var modules, issues []string
	for _, gap := range s.Gaps {
		if mod, ok := strings.CutSuffix(gap, ".collection_unavailable"); ok {
			modules = append(modules, mod)
		} else {
			issues = append(issues, gap)
		}
	}
	if len(modules) > 0 {
		line("  缺少批次  %s", strings.Join(modules, "、"))
	}
	issues = rankedRows(issues, gapPriority)
	for _, gap := range issues[:min(3, len(issues))] {
		line("  待核  %s", endpointGap(gap))
	}
	if len(issues) > 3 {
		line("  另有 %d 项缺口，请用 --json 查看", len(issues)-3)
	}
}

func (r *endpointReport) showExternal(line endpointLine, p *endpointPort, incident bool) {
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "'\\''") + "'" }
	window := ""
	if incident {
		from := r.From.Add(time.Second - time.Nanosecond).Unix()
		till := r.Until.Add(-time.Nanosecond).Unix()
		if from < 0 || till < from || till-from > 31*86400 {
			return
		}
		window = fmt.Sprintf(" --from %d --till %d", from, till)
	}
	line("  可选外部联查（会访问上游）  请先核对 NET_MCP_CONFIG、环境和设备端口绑定")
	line("  GATEWORK_ENVIRONMENT=%s net-mcp diagnose port --device %s --port %s%s", quote(r.Environment), quote(p.Device), quote(p.Port), window)
}

func showEndpointFact(line endpointLine, f endpointFact) {
	st := f.Step
	fields := []string{st.Device, st.Interface, st.AP}
	if st.Device == "" && f.fault() != "" {
		fields = append(fields, st.DeviceKey)
	}
	if st.VLAN > 0 {
		fields = append(fields, fmt.Sprintf("VLAN %d", st.VLAN))
	}
	if st.AuthorizedVLAN > 0 {
		fields = append(fields, fmt.Sprintf("授权 VLAN %d", st.AuthorizedVLAN))
	}
	quality := "待核"
	if f.Usable {
		quality = "推断"
		if st.Basis == "observed" {
			quality = "实采"
		}
	}
	if !st.ObservedAt.IsZero() {
		fields = append(fields, st.ObservedAt.Format(time.RFC3339))
	}
	kind := map[string]string{
		"address": "地址", "auth": "认证", "radio": "无线",
		"ap": "AP", "control": "控制器", "access": "接入",
		"port_state": "端口", "association": "关联", "authorization": "认证",
		"device_policy": "基线", "uplink": "上联", "ap_uplink": "AP 接口",
		"ap_identity": "AP 身份",
	}[st.Kind]
	if kind == "" {
		kind = st.Kind
	}
	code := map[string]string{
		"quality": "链路质量", "no_ipv4": "超过等待期仍无 IPv4 地址", "link_local": "仅有链路本地 IPv4 地址",
		"duplicate_ip": "IPv4 地址冲突", "signal_unknown": "信号强度待核", "signal": "信号强度",
		"evidence_partial": "观测不全", "randomized_mac": "本地管理 MAC", "ipv4_unknown": "IPv4 地址待核",
		"access": "接入方式", "exact": "唯一接入口", "up": "Up",
		"down": "Down", "unknown": "状态待核", "station": "已关联",
		"vlan_conflict": "授权 VLAN 不一致", "authorized_vlan": "授权记录", "ap_physical_only": "仅物理连接",
		"hardware_verified": "硬件身份一致", "station_mac_vlan_and_advertised_ap": "用户本地转发已核对",
	}[st.Code]
	if code == "" {
		code = st.Code
	}
	if f.Severity != "" && f.Usable {
		code += "（" + map[string]string{"ok": "正常", "info": "提示", "warn": "警告", "fail": "异常"}[f.Severity] + "）"
	}
	line("  %s  %s  %s  %s", kind, code, quality, strings.Join(strings.Fields(strings.Join(fields, " ")), " "))
}

// endpointLabels is request-local and allocated only for CLI output. Keep the
// controller-qualified keys through evaluation and digest verification. In
// particular, the "after" AP in a replay can belong to a frozen peer sample
// which is not itself displayed.
type endpointLabels map[string]string

func (names endpointLabels) restore(report *endpointReport) {
	restore := func(v *string) {
		if label, ok := names[*v]; ok {
			*v = label
		}
	}
	sample := func(s *endpointSample) {
		if s == nil {
			return
		}
		for i := range s.Observations {
			restore(&s.Observations[i].Step.AP)
		}
		if s.Comparison != nil {
			for i := range s.Comparison.Changes {
				c := &s.Comparison.Changes[i]
				if c.Field == "ap" {
					restore(&c.Before.Value)
					restore(&c.After.Value)
				}
			}
		}
	}
	for i := range report.Incident {
		sample(&report.Incident[i])
	}
	sample(report.Current)
	sample(report.Replay)
}
