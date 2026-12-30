package suite

import (
	"encoding/json"
	"strings"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/term"
)

type baselineColumn struct{ title, key string }

// Explicit columns keep the display narrow, stable and independent from
// whatever additional fields a future provider may expose.
var baselineColumns = map[string][]baselineColumn{
	"baseline.report.list":     {{"生成时间", "generated_at"}, {"完整性", "integrity"}, {"设备", "summary.devices"}, {"规则", "summary.checks"}, {"未结", "summary.open"}, {"豁免", "summary.waived"}, {"缺证", "summary.gaps"}, {"身份未核验", "summary.identity_unverified"}, {"不完整", "summary.partial"}, {"范围摘要", "scope_sha256"}, {"报告引用", "report_ref"}},
	"baseline.risk.compare":    {{"变化", "transition"}, {"检查项", "rule"}, {"严重度", "severity"}, {"设备键", "device_key"}, {"对象", "object_key"}, {"问题", "finding_id"}, {"变化原因", "transition_reason"}, {"下一步", "next_step"}},
	"baseline.sources":         {{"来源", "kind"}, {"用途", "purpose"}, {"待选择", "requires_choice"}, {"观测时间", "observed_at"}, {"时间依据", "time_basis"}, {"状态", "status"}, {"观测可用", "eligible"}, {"限制", "reason_code"}, {"证据标识", "source_key"}},
	"baseline.groups":          {{"分组", "group_key"}, {"严重度", "severity"}, {"影响设备", "affected_devices"}, {"已评估设备", "assessed_devices"}, {"未结对象", "open_objects"}, {"豁免", "waived"}, {"缺证", "gaps"}, {"代表问题", "finding_id"}, {"分组引用", "group_ref"}},
	"baseline.rules":           {{"检查项", "rule"}, {"专项", "topic"}, {"默认严重度", "severity"}, {"检查内容", "title"}, {"所需维度", "requires"}},
	"baseline.assess":          {{"检查项", "rule"}, {"判定", "status"}, {"完整", "complete"}, {"严重度", "severity"}, {"对象", "object_key"}, {"行", "line"}, {"证据", "evidence_ref"}},
	"baseline.findings":        {{"严重度", "severity"}, {"状态", "open"}, {"检查项", "rule"}, {"设备键", "device_key"}, {"对象", "object_key"}, {"行", "line"}, {"问题", "finding_id"}, {"原因", "reason_code"}},
	"baseline.gaps":            {{"检查项", "rule"}, {"设备键", "device_key"}, {"对象", "object_key"}, {"缺失维度", "dimensions"}, {"原因", "reason_code"}, {"处理", "recovery"}, {"下一步", "next_step"}},
	"baseline.compare":         {{"检查项", "rule"}, {"对象", "object_key"}, {"之前", "before"}, {"之后", "after"}, {"变化", "state"}, {"原因", "reason_code"}},
	"baseline.finding.recheck": {{"检查项", "rule"}, {"问题", "finding_id"}, {"对象", "object_key"}, {"配置复验", "state"}, {"原因", "reason_code"}, {"业务恢复", "service_recovery"}, {"运行复核", "runtime_review"}},
	"baseline.members":         {{"设备键", "device_key"}, {"平台", "platform"}, {"来源", "source"}, {"观测数", "observations"}, {"异常", "failure"}},
	"baseline.collections":     {{"采集批次", "collection_id"}, {"完成时间", "finished_at"}, {"设备", "members"}, {"失败", "failed"}},
	"baseline.current":         {{"设备键", "device_key"}, {"维度", "dimension"}, {"状态", "status"}, {"来源", "source"}, {"回退", "fallback"}, {"观测时间", "observed_at"}, {"异常", "member_failure"}},
	"baseline.model":           {{"维度", "facet"}, {"状态", "status"}, {"证据", "observation_id"}, {"事实", "facts"}},
}

func columnTitles(cols []baselineColumn) []string {
	titles := make([]string, len(cols))
	for i, col := range cols {
		titles[i] = col.title
	}
	return titles
}

func baselineCell(r input, key string) string {
	if field, ok := strings.CutPrefix(key, "summary."); ok {
		summary, _ := r["summary"].(input)
		return baselineValue(summary[field])
	}
	switch key {
	case "source_key":
		for _, k := range []string{"report_ref", "snapshot_id", "collection_id"} {
			if value := property(r, k); value != "" {
				return term.SingleLine(value)
			}
		}
	case "runtime_review":
		review, _ := r[key].(input)
		return strings.TrimSpace(baselineLabel(property(review, "kind")) + " " + baselineValue(review["operation"]))
	case "facts":
		return baselineFacts(r)
	case "open":
		if r[key] == true {
			return "未结"
		}
		if r[key] == false {
			return "已豁免"
		}
	case "purpose", "integrity", "transition", "transition_reason", "next_action", "kind", "severity", "status", "verdict", "state", "reason_code", "recovery", "next_step", "time_basis", "source", "role", "before", "after", "service_recovery":
		return baselineLabel(property(r, key))
	case "scope_sha256", "device_key", "object_key", "finding_id", "observation_id", "evidence_ref", "ref":
		id := property(r, key)
		if len(id) == 64 {
			return term.SingleLine(id[:12])
		}
	}
	return baselineValue(r[key])
}

func baselineValue(v any) string {
	switch x := v.(type) {
	case string:
		return term.SingleLine(x)
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "是"
		}
		return "否"
	case []any:
		var items []string
		for _, item := range x {
			items = append(items, baselineValue(item))
		}
		return strings.Join(items, ", ")
	}
	return ""
}

func baselineFacts(r input) string {
	for _, name := range []string{"nac", "interface", "binding", "service", "compliance"} {
		if f, ok := r[name].(input); ok {
			var facts []string
			for k := range strings.FieldsSeq("rule severity verdict objects service state kind mode shutdown wired_role dot1x mac_auth port_security active_bindings method domain_configured line global_line interface_line") {
				if _, ok := f[k]; ok {
					facts = append(facts, k+"="+term.Dash(baselineCell(f, k)))
				}
			}
			return strings.Join(facts, " ")
		}
	}
	return baselineCell(r, "dialect")
}

func baselineLabel(code string) string {
	if code == "observed_pass" {
		return "观测通过，未销项"
	}
	switch s := report.Status(code); s {
	case report.StatusPass, report.StatusFail, report.StatusDisabled, report.StatusUnsupported, report.StatusError, report.StatusIncomplete, report.StatusNotApplicable, report.StatusWaived:
		return s.Chinese()
	}
	if s, ok := baselineLabels[code]; ok {
		return s
	}
	return term.SingleLine(code)
}

var baselineLabels = map[string]string{
	"invalid_reports": "部分报告未通过校验，请在本机复核", "no_formal_reports": "没有可用的正式报告", "two_reports_required": "需要两份正式报告",
	"ambiguous_reports": "报告生成时间持平，请手动选定", "report_scope_changed": "报告范围不同，请核对范围并指定两份报告",
	"incomplete_comparison": "部分检查不可比，请核对范围及观测时间",

	"assessment": "可巡检", "recheck_candidate": "可尝试复验",
	"verified": "已核验", "invalid": "无效", "new": "新增", "persistent": "持续", "pending": "待复验", "scope": "范围变化", "gaps": "缺证",
	"direct": "直接核对", "auxiliary": "辅助核对", "manual": "人工复核",
	"deviation_changed": "偏差已变化", "no_comparable_checks": "没有可比较的检查项", "assessment_changed": "评估依据变化，请重新巡检",
	"new_observation_required": "需要更新且独立的观测", "original_unverified": "原始观测未核验", "identity_unverified": "身份未核验",
	"review_scope": "核对检查范围", "review_policy": "核对生效策略", "review_identity": "核对设备身份", "select_runtime": "选择运行证据",
	"verify_after_evidence": "核实后次证据", "verify_before_evidence": "核实前次证据", "review_platform_support": "核对平台支持",
	"device_not_found": "未找到设备，请核实设备名、资产 ID 或管理地址", "device_ambiguous": "匹配多台设备，请提供唯一资产 ID 或管理地址",
	"report": "正式报告", "runtime": "运行快照", "collection": "采集批次", "reference_only": "仅供参考", "gap": "缺证", "available": "可读取", "scope_changed": "设备策略范围已变化",
	"ambiguous_observation": "多份观测时间相同，请指定证据", "no_verified_observation": "未找到可核验的配置观测", "evidence_unavailable": "无可用证据",
	"ok": "已完成", "partial": "结果不完整", "findings": "存在未结问题", "failed": "失败", "complete": "完整",
	"critical": "严重", "high": "高", "medium": "中", "low": "低", "info": "提示",
	"policy_mismatch": "与策略不符", "incomplete_assessment": "巡检不完整", "evidence_incomplete": "证据不完整", "incomplete_coverage": "覆盖不足",
	"unsupported_rule": "平台不支持", "object_unverified": "对象未核验", "stale_evidence": "证据已过期",
	"configuration_not_checked": "尚未核验配置", "missing_configuration": "缺少配置", "collection_unavailable": "批次不可用", "snapshot_unavailable": "快照不可用",
	"select_verified_configuration": "选择已核验配置", "review_object_coverage": "复核对象覆盖", "review_rule_coverage": "复核检查范围",
	"new_evidence_required": "需要新证据", "platform_support_required": "核对平台能力", "manual_review": "人工复核",
	"still_open": "仍未解决", "config_resolved": "配置已修复", "insufficient_evidence": "证据不足", "policy_changed": "策略已变化",
	"object_missing": "对象缺失", "not_verified": "未验证", "incomparable": "无法比较",
	"effective_policy_changed": "生效策略已变更", "object_unobserved": "未观测到对象", "observation_time_unverified": "观测时间无法核验",
	"device_mismatch": "设备不匹配", "not_newer": "未取得更新观测", "source_unavailable": "来源不可用",
	"configuration": "配置", "before": "原报告", "stored": "已存档", "reused": "复用", "fallback": "回退", "collected": "采集", "unavailable": "不可用",
	"observation": "逐设备观测", "file_mtime": "文件修改时间", "batch_generated": "批次时间",
}
