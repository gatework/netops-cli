package suite

import (
	"fmt"
	"slices"
	"time"

	store "github.com/gatework/netops/v2/store/environment"
)

func windowGap(code string) string {
	switch code {
	case "wireless.window_inventory_unavailable":
		return "无法确定所选范围内的授权无线控制器"
	case "wireless.window_limit":
		return "时段内批次或设备回执过多，未截取部分数据推断"
	case "wireless.window_empty":
		return "所选范围和时段没有已保存的无线观测"
	case "wireless.window_collection_failed":
		return "本时段所选 AC 只有采集失败回执，无法判断终端是否离线"
	case "wireless.window_supplemental_gap":
		return "部分认证、地址冲突或配置表缺失，相关结论待核实"
	case "wireless.service_recovery_unverified":
		return "再次看到关联不能证明业务已恢复"
	case "wireless.window_network_changed":
		return "终端前后接入不同 SSID，原网络状态待核实"
	case "wireless.window_network_unverified":
		return "缺少可比较的 SSID，无法核实原网络状态"
	case "wireless.window_auth_unverified":
		return "缺少与该次关联匹配的时段内在线会话，不能认定认证失败"
	case "wireless.window_vlan_unverified":
		return "缺少可比较的接入或授权 VLAN"
	case "swtele.ap_port_state_unverified":
		return "已匹配 AP 接口，缺少同期可核实的接口运行状态"
	case "wireless.window_no_samples":
		return "时段内缺少可核实的终端表，不能判定离线"
	case "wireless.window_unavailable":
		return "历史回执无法完整回放或查询期间数据发生变化"
	case "wireless.window_identity_ambiguous":
		return "时段内匹配到多个终端或存在关联冲突，未拼接轨迹"
	case "wireless.window_identity_unverified":
		return "无法用时段内的证据确认终端身份"
	case "wireless.window_incomplete":
		return "部分批次缺少可比的控制器或终端表，无法核实完整轨迹"
	case "wireless.window_session_unverified":
		return "无法仅凭采样确定认证失败原因、地址分配和业务状态"
	}
	return ""
}

func (d *Diagnosis) stopWindow(code string) {
	d.gap(code)
	d.SymptomAssessment = SymptomAssessment{State: "unverified", Summary: windowGap(code) + "。"}
	next := "核对报障时间、时区和设备范围，再查同一时段的控制器日志。"
	switch code {
	case "wireless.window_collection_failed":
		next = "先核对采集任务回执和管理网络可达性，再查相同时段的 AC 日志。"
	case "wireless.window_incomplete":
		next = "先核对各台 AC 的采集回执、终端表和采样时间，再按完整范围重查。"
	case "wireless.window_identity_ambiguous", "wireless.window_identity_unverified":
		next = "请提供报障设备当时的完整 MAC，并核对同一时段各台控制器的终端表。"
	case "wireless.window_inventory_unavailable":
		next = "请核对所选环境、设备清单与控制器筛选条件。"
	case "wireless.window_limit":
		next = "请缩短报障时段或用 --select 缩小设备范围。"
	case "wireless.window_unavailable":
		next = "请按同一时间范围重查，仍不可用时核对原始批次回执。"
	}
	d.NextSteps = append(d.NextSteps, next)
}

func (d *Diagnosis) windowClaims(runs []store.ObservedRun, match windowIdentity) {
	w := d.Window
	var refs, moves, conflicts []string
	for _, e := range w.Events {
		d.addRef(e.CollectionID)
		switch e.Kind {
		case "roam", "reassoc", "inter_ac_roam":
			moves = append(moves, e.CollectionID)
			refs = append(refs, e.CollectionID)
		case "association":
			refs = append(refs, e.CollectionID)
		case "ip_conflict":
			conflicts = append(conflicts, e.CollectionID)
		}
	}
	d.windowPresence()
	if len(w.SupplementalGaps) > 0 {
		d.gap("wireless.window_supplemental_gap")
	}
	for _, r := range runs {
		if slices.Contains(d.Evidence, r.ID) {
			d.Collections = append(d.Collections, r.Run)
		}
	}
	if match.inferred {
		for _, id := range match.evidence {
			d.addRef(id)
		}
		d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_identity", Detail: "时段内仅匹配到一个终端 MAC，以下轨迹按该 MAC 核对。", Evidence: match.evidence})
	}
	if len(refs) == 0 && w.Associations > 0 {
		if a := w.anchor(); a.CollectionID != "" {
			refs = append(refs, a.CollectionID)
		}
	}
	if len(refs) > 0 {
		d.Impact = DiagnosticImpact{Scope: "endpoint", Detail: "仅观察到该终端的接入记录，无法推定其他用户受影响。", Evidence: refs}
	}
	if w.Incomplete {
		d.gap("wireless.window_incomplete")
	}
	if w.Associations == 0 {
		d.gap("wireless.no_association")
	}
	if len(conflicts) > 0 {
		d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_conflict_observed", Detail: fmt.Sprintf("读到 %d 条冲突记录，可能重复，记录发生时间待核实。", w.Conflicts), Evidence: slices.Compact(conflicts)})
	}
	d.assessWindow(moves, conflicts)
	d.windowEcho()
}

func (d *Diagnosis) assessWindow(moves, conflicts []string) {
	w := d.Window
	a := SymptomAssessment{State: "unverified", Summary: "无法从终端表确认本次报障的原因。"}
	next := "对照同一时段的关联、认证和地址分配日志。"
	switch d.Symptom {
	case "disconnect", "roam":
		if d.Symptom == "disconnect" {
			d.gap("wireless.disconnect_history_unverified")
			a.Summary = "采样不能确认掉线次数或时长，单台控制器未见终端也不能证明掉线。"
			next = "核对同一时段终端断开原因、重关联记录和 AP 上联端口事件。"
		} else {
			d.gap("wireless.roam_history_unverified")
			a.Summary = "采样不足以判断漫游是否异常。"
			next = "对照切换前后两个 AP 的信号、重认证和漫游日志。"
		}
		if len(moves) > 0 && !w.Incomplete {
			a.State = "clues"
			a.Summary = fmt.Sprintf("有 %d 次接入切换、%d 次重关联线索。", w.Roams, w.Reassociations) + a.Summary
			d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "wireless.window_transition", Detail: "接入变化可能与报障相关，需核对实际中断时刻。", Evidence: moves})
		}
		if d.Symptom == "disconnect" {
			a, next = d.disconnectAdvice(a, next)
		}
	case "slow":
		d.gap("wireless.throughput_unverified")
		next = "核对报障时段的终端信号、信道利用率与应用实测速率。"
	case "address":
		d.gap("wireless.window_session_unverified")
		next = "核对冲突原始时间、DHCP 租约与终端当时使用的地址。"
		if len(conflicts) > 0 {
			a.State = "clues"
			a.Summary = "读到地址冲突记录，尚未确认冲突发生在报障时段。"
		}
	default:
		d.gap("wireless.window_session_unverified")
		if d.Symptom == "auto" {
			a = SymptomAssessment{State: "not_requested", Summary: "按时段核对终端接入。"}
		}
	}
	if w.Incomplete {
		next = "先核对缺失批次和各台 AC 的采样时间，再判断是否发生切换。"
	}
	d.SymptomAssessment = a
	d.NextSteps = append(d.NextSteps, next)
}

func (w *DiagnosticWindow) render(line func(string, ...any)) {
	line("核查范围  %s 至 %s（不含终点），仅无线接入及上联", w.Start.Format(time.RFC3339Nano), w.End.Format(time.RFC3339Nano))
	if w.Samples == 0 {
		return
	}
	line("时段采样  %d 台 AC，%d 批，%d 次终端表观测，关联 %d，主备副本 %d，单机未见 %d", w.Controllers, w.Rounds, w.Samples, w.Associations, w.Replicas, w.Absences)
	labels := map[string]string{"association": "有关联", "absent": "该 AC 未见", "roam": "AP 切换线索", "inter_ac_roam": "跨 AC 切换线索", "reassoc": "重关联线索", "ip_conflict": "读到冲突记录"}
	for _, e := range w.Events {
		line("  %s  %s  AC %s  批次 %s", e.ObservedAt.Format(time.RFC3339), labels[e.Kind], shortController(e.DeviceKey), e.CollectionID)
	}
}
