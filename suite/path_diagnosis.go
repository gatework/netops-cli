package suite

import (
	"strings"

	fabric "github.com/gatework/fabric/operator"
)

// A priority for investigation is not a causal verdict. Keep the independent
// observations in Impact even when another issue is more urgent.
type pathDiagnosis struct {
	Finding    string   `json:"finding"`
	Conclusion string   `json:"conclusion"`
	Next       string   `json:"next"`
	Evidence   []string `json:"evidence,omitempty"`
}

func (r *pathReport) diagnosePath(q pathRequest, doc *taskResult) {
	d := pathDiagnosis{
		Finding:    "application_unverified",
		Conclusion: "现有网络观测不足以确认应用可用性。",
		Next:       "按业务方向核对服务、应用请求结果及同一时段的日志。",
	}
	r.Diagnosis = &d
	for _, finding := range []string{"deny", "observed_down", "conflicting_states", "registration_mismatch"} {
		for _, x := range r.Impact {
			if x.Decision != finding && x.Reason != finding {
				continue
			}
			d.Finding, d.Conclusion, d.Evidence = finding, x.Detail, x.Evidence
			switch finding {
			case "deny":
				d.Finding = "snapshot_denied"
				d.Next = "先确认实际流量经过的防火墙和生效策略版本，再核对该方向的规则。"
			case "observed_down", "conflicting_states":
				d.Next = "核对 " + x.Endpoint + " 的接入口、接口索引和采样时间，确认是否有端口状态变化。"
			default:
				d.Next = "核对 " + x.Endpoint + " 的所属地址空间、转发域和终端迁移记录。"
			}
			return
		}
	}
	if issue := priorityGap(doc); issue != "" {
		d.Finding = issue
		d.Conclusion = "范围或时效不足，暂时无法判断当前业务路径。"
		d.Next = explainLocationIssue(issue)
		return
	}
	if r.Fabric != nil && r.Fabric.Trace.Break != nil && r.Fabric.Trace.Break.Verdict == fabric.PathVerdictFail {
		hop := r.Fabric.Trace.Break
		d.Finding = "fabric.forwarding_break"
		d.Conclusion = "所选批次的 Fabric 转发检查发现异常，" + hop.Direction + " " + hop.Step + "。实际业务影响待核。"
		d.Next = hop.Hint
		if d.Next == "" {
			d.Next = "核对异常跳及其前一跳在同一批次的转发记录。"
		}
		d.Evidence = r.Fabric.Evidence
		return
	}
	if r.ambiguousPath() {
		d.Finding = "ambiguous_endpoint"
		d.Conclusion = "端点对应多个位置，尚不能确认唯一转发路径。"
		d.Next = "按候选补充对应一端的区域、VRF、VLAN 或 VNI，沿用原环境和批次。"
		return
	}
	for _, issue := range doc.issues {
		code := property(issue, "code")
		if strings.HasPrefix(code, "wireless.") && (r.Fabric != nil || r.SWTele != nil) {
			continue
		}
		d.Finding = code
		d.Conclusion = "路径证据不完整，业务影响待核。"
		d.Next = explainLocationIssue(code)
		return
	}
	if len(q.Pins) > 0 {
		d.Finding = "pinned_replay"
		d.Conclusion = "所选批次仅反映历史观测，当前业务状态待核。"
		d.Next = "按原时段对照业务请求记录。如需当前结论，请单独查当前同范围观测。"
	}
}

func (r *pathReport) ambiguousPath() bool {
	if r.Fabric == nil || len(r.Fabric.Trace.Hops) > 0 {
		return false
	}
	src, dst := r.Fabric.SourceCandidates, r.Fabric.DestinationCandidates
	return len(src.Attached)+len(src.Remote) > 1 || len(dst.Attached)+len(dst.Remote) > 1
}

func priorityGap(doc *taskResult) string {
	for _, issue := range doc.issues {
		code := property(issue, "code")
		if strings.HasPrefix(code, "stale_") || strings.HasSuffix(code, ".time_unverified") || strings.Contains(code, ".region_") {
			return code
		}
	}
	return ""
}
