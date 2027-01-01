package suite

import (
	"fmt"
	"slices"
	"strings"
)

// DiagnosticClaim ties a bounded fact, exclusion or hypothesis to evidence
// already exposed by this diagnosis. Detail never contains device transcripts.
type DiagnosticClaim struct {
	Code     string   `json:"code"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence"`
}

// DiagnosticImpact scopes the observation, not the number of affected users.
type DiagnosticImpact struct {
	Scope    string   `json:"scope"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence"`
}

// SymptomAssessment answers the reported question independently of the
// severity of any incidental findings in the same evidence.
type SymptomAssessment struct {
	State   string `json:"state"`
	Summary string `json:"summary"`
}

func (d *Diagnosis) needsHistory() bool {
	return d.Symptom == "disconnect" || d.Symptom == "roam"
}

func (d *Diagnosis) assessSnapshot() {
	assessment := SymptomAssessment{State: "unverified"}
	switch {
	case d.Symptom == "auto":
		assessment.State, assessment.Summary = "not_requested", "按现有观测核对终端接入。"
	case d.Target == "" || d.uncertainControllers() || slices.Contains(d.Gaps, "wireless.station_unverified"):
		assessment.Summary = "尚未确认唯一终端，无法把异常归到这张工单。"
	case d.Symptom == "disconnect":
		assessment.Summary = "单次采样无法确认是否掉线、发生次数或中断时长。"
	case d.Symptom == "roam":
		assessment.Summary = "单次采样无法判断漫游过程，需核对切换前后的记录。"
	case d.Symptom == "slow":
		assessment.Summary = "尚无报障时段的实测速率，无法确认用户感受到的网速。"
	default:
		assessment.Summary = "现有证据不足以解释本次报障。"
	}
	if len(d.Hypotheses) > 0 && d.Symptom != "auto" {
		assessment.State = "clues"
		assessment.Summary = "发现相关线索，仍需核实是否导致本次报障。"
	}
	d.SymptomAssessment = assessment
}

func (d *Diagnosis) usable(module string) bool {
	for _, reason := range []string{"stale_evidence", "time_unverified", "mixed_collection", "incomplete_collection", "collection_failed"} {
		if slices.Contains(d.Gaps, module+"."+reason) {
			return false
		}
	}
	return true
}

func (d *Diagnosis) summarize() {
	if d.usable("wireless") && !slices.Contains(d.Gaps, "wireless.station_unverified") {
		for _, s := range d.Steps {
			if s.Kind == "association" && s.Code == "station" && s.Basis == "observed" && s.ObservationID != "" {
				d.stationClaims(s)
				break
			}
		}
	}
	d.guidance()
	d.assessSnapshot()
}

func (d *Diagnosis) stationClaims(association DiagnosticStep) {
	refs := slices.Concat([]string{association.ObservationID}, association.Evidence)
	d.Impact = DiagnosticImpact{Scope: "endpoint", Detail: "仅核实所查终端的接入记录，其他用户和业务影响待确认。", Evidence: refs}
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.associated", Detail: "采集时终端有唯一可核对的无线关联。", Evidence: refs})
	d.Exclusions = append(d.Exclusions, DiagnosticClaim{Code: "wireless.not_associated", Detail: "仅排除采集时未关联，仍可能发生间歇性掉线。", Evidence: refs})
	uplink := ""
	for _, step := range d.Steps {
		if step.Kind == "ap_uplink" && d.linked("swtele") && step.Basis == "observed" && len(step.Evidence) > 0 {
			uplink = step.DeviceKey
			d.Facts = append(d.Facts, DiagnosticClaim{Code: "swtele.ap_uplink", Detail: "终端 MAC、VLAN、AP 邻居和接入口观测时间一致。", Evidence: step.Evidence})
		}
	}
	for _, step := range d.Steps {
		switch step.Module {
		case "wireless":
			if step.Branch == "" && step.DeviceKey == association.DeviceKey {
				d.wirelessClaim(step, refs)
			}
		case "bam":
			if step.Code == "ip_mac_match" && d.linked("bam") {
				d.Facts = append(d.Facts, DiagnosticClaim{Code: "bam.ip_mac_match", Detail: "同期唯一地址登记与无线终端 IP 和 MAC 相符。", Evidence: step.Evidence})
				d.Exclusions = append(d.Exclusions, DiagnosticClaim{Code: "bam.registration_mismatch", Detail: "仅排除这份地址登记与终端 MAC 不符，仍需核实租约。", Evidence: step.Evidence})
			}
		case "baseline":
			if step.DeviceKey == association.DeviceKey || uplink != "" && step.DeviceKey == uplink {
				d.baselineClaim(step, refs)
			}
		case "fabric":
			if step.Code == "forwarding_break" && uplink != "" && d.linked("fabric") {
				d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "fabric.forwarding_break", Detail: "关联路径的转发检查出现异常，需核实实际业务路径。", Evidence: step.Evidence})
			}
		}
	}
}

func (d *Diagnosis) linked(module string) bool {
	return d.usable(module) && !slices.Contains(d.Gaps, "runtime_time_skew")
}

func (d *Diagnosis) baselineClaim(step DiagnosticStep, refs []string) {
	if !d.usable("baseline") || step.ObservationID == "" || step.Kind != "device_policy" || !strings.HasSuffix(step.Code, ".fail") {
		return
	}
	refs = slices.Concat(refs, []string{step.ObservationID})
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "baseline.access_rule_failed", Detail: "关联设备的接入基线有未通过的检查项。", Evidence: refs})
	if d.Symptom == "connect" || d.Symptom == "auto" || d.Symptom == "address" {
		d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "baseline.access_policy", Detail: "接入策略偏差可能影响授权，请核对未通过的规则是否实际作用于该终端。", Evidence: refs})
	}
}

func (d *Diagnosis) wirelessClaim(step DiagnosticStep, refs []string) {
	if step.Code == "quality" && step.RSSI > 0 && step.QualityScore != nil {
		detail := fmt.Sprintf("控制器记录的 RSSI 为 %d，链路质量评分 %d/100", step.RSSI, *step.QualityScore)
		if step.ChannelUsage != nil {
			detail += fmt.Sprintf("，信道利用率 %d%%", *step.ChannelUsage)
		}
		d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.quality_score", Detail: detail + "。", Evidence: slices.Concat(refs, []string{step.Collection})})
	}
	if step.Kind == "authorization" && step.Basis == "observed" && step.ObservationID != "" && step.AuthorizedVLAN != 0 {
		refs = slices.Concat(refs, []string{step.ObservationID})
		d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.authorized_vlan", Detail: fmt.Sprintf("同期会话的授权 VLAN 为 %d。", step.AuthorizedVLAN), Evidence: refs})
		switch {
		case step.Code == "vlan_conflict":
			d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.vlan_conflict", Detail: fmt.Sprintf("接入 VLAN %d 与授权 VLAN %d 不同。", step.VLAN, step.AuthorizedVLAN), Evidence: refs})
			switch d.Symptom {
			case "auto", "connect", "address", "unreachable":
				d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "wireless.vlan_conflict", Detail: "接入与授权 VLAN 的偏差可能影响地址分配和访问。", Evidence: refs})
			}
		case step.VLAN != 0 && step.VLAN == step.AuthorizedVLAN:
			d.Exclusions = append(d.Exclusions, DiagnosticClaim{Code: "wireless.vlan_conflict", Detail: "本次接入与授权 VLAN 一致。", Evidence: refs})
		}
		return
	}
	if step.Level != "warn" && step.Level != "fail" {
		return
	}
	if detail := wirelessHypothesis(d.Symptom, step.Code); detail != "" {
		d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "wireless." + step.Code, Detail: detail, Evidence: slices.Concat(refs, []string{step.Collection})})
	}
}

// A rule can remain in the raw steps without explaining this complaint. Never
// turn informational findings or missing tables into suspected failures.
func wirelessHypothesis(symptom, code string) string {
	related := func(scenarios ...string) bool { return symptom == "auto" || slices.Contains(scenarios, symptom) }
	switch {
	case code == "blocked" && related("connect", "disconnect", "unreachable"):
		return "存在终端黑名单记录，需核对是否在报障时段生效。"
	case code == "randomized_mac_auth" && related("connect"):
		return "本地管理 MAC 可能与准入登记不一致，请核对终端实际使用的 MAC。"
	case code == "quality" && related("slow", "disconnect", "roam"):
		return "无线链路质量评分偏低，需对照信号、干扰和实际速率。"
	case code == "legacy_phy" && related("slow"):
		return "终端使用较旧的无线接入模式，可能限制速率。"
	case (code == "sticky" || code == "coverage_gap" || code == "ping_pong") && related("roam", "disconnect", "slow"):
		return "覆盖或漫游检查提示异常，需结合相邻 AP 和时间序列核实。"
	case code == "echo_loss" && related("disconnect", "roam", "slow"):
		return "AP 与控制器之间存在 Echo 丢失，需核对同期上联质量。"
	case (code == "no_ipv4" || code == "link_local") && related("address", "connect", "unreachable"):
		return "未见可用 IPv4 地址，请核实地址分配、网关及中继。"
	case (code == "duplicate_ip" || code == "conflicts") && related("address", "connect", "disconnect", "unreachable"):
		return "发现地址冲突线索，请核对冲突时间、MAC 和地址空间。"
	}
	return ""
}

func (d *Diagnosis) guidance() {
	switch {
	case slices.Contains(d.Gaps, "wireless.ambiguous_account"):
		d.NextSteps = append(d.NextSteps, "账号匹配到多个终端或关联记录有冲突，请提供报障设备当时使用的完整 MAC 或 IP。")
	case d.uncertainControllers():
		d.NextSteps = append(d.NextSteps, d.coverageHint())
	case d.Target == "":
		d.NextSteps = append(d.NextSteps, "核对报障时间、账号全名和控制器范围，或提供终端当时的 MAC 或 IP。")
	case !d.usable("wireless") || slices.Contains(d.Gaps, "wireless.station_unverified"):
		d.NextSteps = append(d.NextSteps, "先核对报障时间、终端 MAC 和所选范围内的控制器观测。")
	}
	if slices.Contains(d.Gaps, "wireless.vlan_conflict") && !d.needsHistory() && d.Symptom != "slow" {
		d.NextSteps = append(d.NextSteps, "对照同一会话的接入 VLAN、授权 VLAN 和实际地址池。")
	}
	if slices.Contains(d.Gaps, "firemon.snapshot_denied") {
		d.NextSteps = append(d.NextSteps, "先确认实际流量经过的防火墙和生效版本，再核实该方向的规则。")
	}
	switch d.Symptom {
	case "connect":
		d.NextSteps = append(d.NextSteps, "按失败时间核对关联、认证回执和终端获取地址的先后顺序。")
	case "slow":
		d.gap("wireless.throughput_unverified")
		d.NextSteps = append(d.NextSteps, "对照同一时段的信号、信道利用率和应用实测速率。")
	case "disconnect":
		d.gap("wireless.disconnect_history_unverified")
		d.NextSteps = append(d.NextSteps, "请先确认掉线的起止时间和时区，再对照同一时段的重关联、离线日志和 AP 上联记录。")
	case "roam":
		d.gap("wireless.roam_history_unverified")
		d.NextSteps = append(d.NextSteps, "请先确认漫游异常的起止时间和时区，再核对切换前后两个 AP 的信号与关联记录。")
	case "address":
		d.NextSteps = append(d.NextSteps, "核对报障时的 IP、MAC、授权 VLAN、租约和地址登记。")
	case "unreachable":
		d.NextSteps = append(d.NextSteps, "核对目标协议、端口、实际转发路径和同一时段的应用请求结果。")
	default:
		if len(d.NextSteps) == 0 {
			d.NextSteps = append(d.NextSteps, "结合报障时间和具体现象核实终端接入与业务请求记录。")
		}
	}
	if d.To != "" {
		d.gap("service.application_unverified")
	}
}

func (d *Diagnosis) renderSummary(line func(string, ...any)) {
	label := map[string]string{
		"auto": "接入核查", "slow": "网速慢", "connect": "连接失败", "disconnect": "频繁掉线",
		"roam": "漫游异常", "address": "地址异常", "unreachable": "目标不可达",
	}[d.Symptom]
	line("报障现象  %s", label)
	if d.SymptomAssessment.Summary != "" && d.SymptomAssessment.State != "not_requested" {
		line("现象判断  %s", d.SymptomAssessment.Summary)
	}
	// In an ordinary lookup show the association before any advice about
	// its authorization. A reported symptom gets the response first.
	lead := d.Symptom != "auto" || d.Window != nil
	if lead && len(d.NextSteps) > 0 {
		line("下一步  %s", d.NextSteps[0])
	}
	if d.Window != nil {
		d.Window.render(line)
		if d.Window.Samples == 0 {
			return
		}
	}
	if c := d.ControllerCoverage; c != nil && c.Basis != "unavailable" {
		scope := "所选清单"
		if c.Basis == "batch" {
			scope = "固定批次内"
		}
		line("无线覆盖  %s %d/%d 台 AC 有回执，%d 台终端表可核实", scope, c.Observed, c.Expected, c.Verified)
	}
	for _, section := range []struct {
		name   string
		claims []DiagnosticClaim
	}{{"已确认", d.Facts}, {"可排除", d.Exclusions}, {"候选原因", d.Hypotheses}} {
		for _, claim := range section.claims {
			line("%s  %s", section.name, claim.Detail)
		}
	}
	if len(d.Hypotheses) == 0 {
		line("候选原因  当前证据不足以归因。")
	}
	line("影响范围  %s", d.Impact.Detail)
	for i, next := range d.NextSteps {
		switch {
		case i > 0:
			line("继续核对  %s", next)
		case !lead:
			line("下一步  %s", next)
		}
	}
}

func ticketGap(gap string) string {
	if msg := windowGap(gap); msg != "" {
		return msg
	}
	switch gap {
	case "wireless.account_not_found":
		return "所选批次未找到完整账号，不能据此认定终端离线"
	case "wireless.ambiguous_account":
		return "账号有多个候选或关联冲突，暂不选择终端"
	case "wireless.incomplete_account_scope":
		return "无线观测覆盖或时间不完整，无法唯一定位账号"
	case "wireless.throughput_unverified":
		return "无线评分无法代替终端和应用的实际吞吐量"
	case "wireless.disconnect_history_unverified":
		return "终端表采样无法确认掉线次数和中断时长"
	case "wireless.roam_history_unverified":
		return "终端表采样不足以判断漫游是否异常"
	case "service.application_unverified":
		return "转发表和配置快照无法证明业务请求成功"
	case "bam.address_unverified":
		return "未核实该终端的唯一 IPv4 地址，未关联地址登记"
	case "bam.registration_unverified":
		return "当前范围缺少可与无线终端核对的唯一地址登记"
	case "bam.registration_mismatch":
		return "地址登记与终端未能匹配，请核对地址空间、租约与终端迁移"
	}
	return ""
}
