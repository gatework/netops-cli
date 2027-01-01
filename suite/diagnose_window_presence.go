package suite

import (
	"fmt"
	"time"

	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

// Keep the observations bounding the last negative run even when routine
// entries have been displaced by the display limit. The whole batch, not
// the last AC to answer, is the evidence for an all-AC negative.
func (d *Diagnosis) windowPresence() {
	p := d.Window.Presence
	if p == nil {
		return
	}
	var ids []string
	for _, ref := range []*ac.StationWindowEvent{p.Before, p.Missing, p.After} {
		if ref != nil {
			d.addRef(ref.CollectionID)
			ids = append(ids, ref.CollectionID)
		}
	}
	if p.Missing == nil {
		return
	}
	detail := fmt.Sprintf("连续 %d 轮在所选全部 AC 的终端表中未见该终端", p.MissingRounds)
	switch p.State {
	case "seen_again":
		detail += "，前后均在同一 SSID 观察到关联。"
		d.gap("wireless.service_recovery_unverified")
	case "network_changed":
		detail += "，前后关联的 SSID 不同。"
		d.gap("wireless.window_network_changed")
	case "network_unverified":
		detail += "，无法确认前后是否接入同一 SSID。"
		d.gap("wireless.window_network_unverified")
	case "absent_after_seen":
		detail += "，截至时段末尾未再观察到关联。"
	case "first_seen":
		detail += "，随后首次观察到关联，缺少更早的关联记录。"
	default:
		detail += "。"
	}
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_" + p.State, Detail: detail, Evidence: ids})
}

// AP command clocks can differ from both station polls. A counter
// increase is a path clue, never a count of station disconnections.
func (d *Diagnosis) windowEcho() {
	ap := d.Window.APEcho
	if ap == nil {
		return
	}
	ids := []string{ap.Before.CollectionID, ap.After.CollectionID}
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_ap_echo", Evidence: ids,
		Detail: fmt.Sprintf("%s 至 %s，同一 AP 到 AC 的 CAPWAP 保活请求计数增加 %d，未收到响应计数增加 %d。",
			ap.Before.ObservedAt.Format(time.RFC3339Nano), ap.After.ObservedAt.Format(time.RFC3339Nano), ap.Requests, ap.Lost)})
	if ap.Lost > 0 && (d.Symptom == "disconnect" || d.Symptom == "slow") {
		d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "wireless.window_ap_echo_loss", Evidence: ids,
			Detail: "AP 与 AC 间的链路可能有波动，保活丢失不能直接解释终端中断。"})
		d.NextSteps = append(d.NextSteps, "对照上述保活采样时段，核对 AP 上联端口事件和同 AP 其他终端的报障。")
	}
}

func (d *Diagnosis) disconnectAdvice(a SymptomAssessment, next string) (SymptomAssessment, string) {
	p := d.Window.Presence
	if p == nil || p.Missing == nil {
		return a, next
	}
	switch p.State {
	case "seen_again":
		a.State = "clues"
		a.Summary = "所选 AC 一度均未见该终端，随后在同一 SSID 再次出现。掉线原因和业务恢复仍待核实。"
		next = fmt.Sprintf("先核对 %s 至 %s 的断开与重认证日志，再让用户复测原业务。", p.Before.ObservedAt.Format(time.RFC3339Nano), p.After.ObservedAt.Format(time.RFC3339Nano))
	case "absent_after_seen":
		a.State = "clues"
		a.Summary = "曾有关联，后续完整采样均未再见到终端，无法确定是否仍离线。"
		next = fmt.Sprintf("从最后一次观察到关联的 %s 起，核对 AC 断开原因和终端是否离开现场。", p.Before.ObservedAt.Format(time.RFC3339Nano))
	case "network_changed", "network_unverified":
		a.Summary = "未见终端前后的记录不能证明原无线网络已恢复。"
		next = "先确认报障时使用的 SSID，再核对原网络上的断开和重新接入记录。"
	case "not_seen", "first_seen":
		a.Summary = "缺少未见终端之前的关联记录，无法确认曾经掉线。"
		next = "核对终端当时使用的 MAC 和接入范围，将查询起点提前到已知在线时刻。"
	}
	return a, next
}

// Reuse the verified same-controller authorization. A session timestamp
// belongs to its own command. An earlier session cannot prove that the
// station was authorized after it reappeared.
func (d *Diagnosis) windowSession(c *wireless.AssociationCandidate) {
	w := d.Window
	p := w.Presence
	if p == nil || p.After == nil || p.State == "network_changed" || p.State == "network_unverified" {
		return
	}
	session, ok := w.sessionAt(c)
	if !ok {
		if p.Missing != nil || d.Symptom == "connect" || d.Symptom == "address" {
			d.gap("wireless.window_auth_unverified")
		}
		return
	}
	refs := []string{c.ObservationID, session.ObservationID}
	for _, id := range refs {
		d.addRef(id)
	}
	vlan := c.Stations[0].VLAN
	d.Steps = append(d.Steps, DiagnosticStep{
		Module: "wireless", Kind: "authorization", Basis: "observed", Code: "window_session_observed",
		Collection: w.anchor().CollectionID, DeviceKey: c.DeviceKey, ObservedAt: session.ObservedAt, ObservationID: session.ObservationID,
		VLAN: vlan, AuthorizedVLAN: session.AuthorizedVLAN, Evidence: refs,
	})
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_session_observed", Evidence: refs,
		Detail: fmt.Sprintf("%s 同一 AC 有匹配的在线认证会话。", session.ObservedAt.Format(time.RFC3339Nano))})
	if vlan <= 0 || session.AuthorizedVLAN <= 0 {
		d.gap("wireless.window_vlan_unverified")
		return
	}
	if vlan == session.AuthorizedVLAN {
		if d.Symptom == "connect" {
			d.SymptomAssessment.Summary = "该次采样有在线会话，接入与授权 VLAN 一致。其他时刻的接入失败仍待核实。"
			d.NextSteps[0] = "先核对报障时刻的认证失败日志，再核对地址租约和原业务请求。"
		}
		d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_vlan_match", Evidence: refs,
			Detail: fmt.Sprintf("该次接入与认证授权的 VLAN 一致，均为 %d。", vlan)})
		return
	}
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.window_vlan_mismatch", Evidence: refs,
		Detail: fmt.Sprintf("该次接入 VLAN 为 %d，认证授权 VLAN 为 %d。", vlan, session.AuthorizedVLAN)})
	if d.Symptom == "address" || d.Symptom == "connect" || d.Symptom == "auto" {
		d.Status = "findings"
		d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: "wireless.window_vlan_mismatch", Evidence: refs,
			Detail: "授权与接入 VLAN 不一致可能影响地址分配，需核对策略与租约。"})
		d.SymptomAssessment = SymptomAssessment{State: "clues", Summary: "发现接入与授权 VLAN 不一致，尚未确认是报障原因。"}
		d.NextSteps[0] = "先核对该次授权 VLAN 与接入侧生效 VLAN，再查 DHCP 租约。"
	}
}

func (w *DiagnosticWindow) sessionAt(c *wireless.AssociationCandidate) (*wireless.AuthSession, bool) {
	if c == nil || c.ObservationID == "" || len(c.Stations) != 1 {
		return nil, false
	}
	st := &c.Stations[0]
	if st.SessionGap != "" || len(st.Sessions) != 1 {
		return nil, false
	}
	s := &st.Sessions[0]
	if !matchesStation(*c, *st, *s) || s.ObservedAt.Before(w.Start) || !s.ObservedAt.Before(w.End) ||
		w.Presence.Missing != nil && s.ObservedAt.Before(c.ObservedAt) {
		return nil, false
	}
	return s, true
}
