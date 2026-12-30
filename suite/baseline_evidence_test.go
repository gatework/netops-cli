package suite

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	baseline "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/term"
)

func baselineOutput(t *testing.T, doc, args input, want ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := renderBaselineEvidence(&out, doc, args, baseline.AtomicOperations()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Errorf("missing %q in %s", s, text)
		}
	}
	for _, s := range []string{"map[", "hidden-raw", "\x1b", "baseline.refresh.one"} {
		if strings.Contains(text, s) {
			t.Errorf("unexpected %q in %s", s, text)
		}
	}
	return text
}

func TestBaselineEvidenceReportPaging(t *testing.T) {
	t.Parallel()
	key, id, rev := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	report := "含 空格/shift'x $(name)"
	args := input{"environment": "lab", "report": report, "limit": 20, "rule": "clock.timezone"}
	doc := input{
		"operation": "baseline.findings", "status": "partial",
		"issues": []input{{"code": "incomplete_assessment"}},
		"result": input{
			"summary": input{"devices": 4, "open": 3, "waived": 1, "gaps": 1},
			"rows":    []input{{"device_key": key, "finding_id": id, "rule": "clock.timezone", "severity": "high", "open": true, "reason_code": "policy_mismatch", "raw": "hidden-raw"}},
			"total":   4, "next_offset": 1, "revision": rev},
		"evidence":     []input{{"role": "configuration", "ref": "proof", "time_basis": "file_mtime", "report_only": true}},
		"next_actions": []input{{"operation": "baseline.refresh.one", "arguments": input{"device_key": key}}}}
	got := baselineOutput(t, doc, args, "未结 3 项", "证据缺口 1 项", "已豁免 1 项", "高", "与策略不符", "文件修改时间", "仅报告", "proof",
		"诊断首项 netops evidence baseline.diagnose", "--device_key="+key, "--finding_id="+id, "下一页 netops evidence baseline.findings", "--offset=1", "--revision="+rev, "--environment=lab", "--rule=clock.timezone")
	if strings.Count(got, term.ShellCommand([]string{"--report=" + report})) != 2 || strings.Contains(got, "--json") || args["offset"] != nil {
		t.Fatalf("lost local input or changed output mode: %s", got)
	}
}

func TestBaselineEvidenceFacts(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("a", 64)
	args := input{"environment": "lab", "device_key": key}
	doc := input{"operation": "baseline.diagnose", "status": "findings",
		"result": input{"rows": []input{{"finding": input{"rule": "clock.timezone", "finding_id": key, "open": false}, "fact": input{"property": "utc_offset", "expected": "+08:00", "observed": "+07:00", "excerpt": "hidden-raw"},
			"lines": []int{7, 9}, "additional_lines": 1, "policy_sha256": "abc", "evidence_complete": true}}},
		"evidence":     []input{{"ref": "before", "role": "before", "source_verified": true}, {"ref": "after", "source_verified": false}},
		"next_actions": []input{{"operation": "baseline.current", "arguments": input{"device_key": key}, "cli": []string{"hidden-raw"}}}}
	baselineOutput(t, doc, args, "已豁免", "utc_offset", "期望 +08:00", "实际 +07:00", "配置行 7, 9", "另有 1 行", "策略摘要 abc", "已核验", "未核验", "下一步 netops evidence baseline.current", "--environment=lab")
}

func TestBaselineEvidenceStates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		op   string
		row  input
		want []string
	}{
		{"finding.recheck", input{"state": "insufficient_evidence", "reason_code": "observation_time_unverified", "service_recovery": "not_verified"}, []string{"证据不足", "业务恢复", "未验证", "观测时间无法核验"}},
		{"finding.recheck", input{"state": "config_resolved", "service_recovery": "not_verified"}, []string{"配置已修复", "业务恢复", "未验证"}},
		{"compare", input{"state": "observed_pass"}, []string{"观测通过，未销项"}},
		{"model", input{"interface": input{"mode": "access", "line": 42, "raw": "hidden-raw", "shutdown": false}}, []string{"mode=access", "line=42", "shutdown=否"}},
		{"gaps", input{"rule": "ntp.servers", "dimensions": []string{"configuration", "ntp"}, "reason_code": "object_unverified", "next_step": "review_object_coverage", "recovery": "manual_review"}, []string{"对象未核验", "configuration, ntp", "人工复核", "复核对象覆盖"}},
		{"assess", input{"complete": false, "status": "fail"}, []string{"未通过", "否"}},
		{"rules", input{"title": "时钟\n\x1b", "severity": "medium"}, []string{"时钟\\u000a\\u001b", "中"}},
	} {
		t.Run(tc.op, func(t *testing.T) {
			t.Parallel()
			baselineOutput(t, input{"operation": "baseline." + tc.op, "status": "partial", "result": input{"rows": []input{tc.row}}}, input{}, tc.want...)
		})
	}
}

func TestBaselineEvidenceReplay(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("a", 64)
	args := input{"environment": "lab", "snapshot_id": key}
	doc := input{"operation": "baseline.members", "status": "partial", "result": input{"snapshot_id": key, "members": []input{{"device_key": key, "platform": "h3c", "observations": 0}}, "next_offset": 1},
		"issues": []input{{"code": "configuration_not_checked"}}, "evidence": []string{key}}
	baselineOutput(t, doc, args, "尚未核验配置", "观测数", "h3c", "下一页 netops evidence baseline.members", "--snapshot_id="+key, "--offset=1")
	doc["result"] = nil
	baselineOutput(t, doc, args, "尚未核验配置")
	if err := renderBaselineEvidence(brokenBaselineWriter{}, doc, args, nil); !errors.Is(err, errOutput) {
		t.Fatal(err)
	}
}

type brokenBaselineWriter struct{}

var errOutput = errors.New("closed output")

func (brokenBaselineWriter) Write([]byte) (int, error) { return 0, errOutput }

func TestBaselineShiftDisplay(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("a", 64)
	report := input{"report_ref": key, "scope_sha256": key, "generated_at": "2026-01-10T12:00:00Z", "integrity": "verified", "summary": input{"devices": 17, "checks": 4, "open": 2, "waived": 0, "gaps": 1, "identity_unverified": 0, "partial": true, "private": "hidden-raw"}}
	baselineOutput(t, input{"operation": "baseline.report.list", "status": "partial", "result": input{"invalid": 2, "rows": []input{report}}}, input{}, "2 份无效报告", "范围摘要", "17", "已核验", "2026-01-10T12:00:00Z", key)
	scope := input{"common_devices": 12, "added_devices": 3, "absent_devices": 2, "device_rules": input{"total": 80, "comparable": 0, "scope_changed": 80}}
	summary := input{"prior_open": 4, "after_open": 6, "pending": 4, "incomparable": 5, "gaps": 7}
	doc := input{"operation": "baseline.risk.compare", "status": "partial", "result": input{"scope": scope, "summary": summary, "rows": []input{{"transition": "incomparable", "transition_reason": "deviation_changed", "rule": "ntp.servers", "hidden": "hidden-raw"}}}}
	baselineOutput(t, doc, input{}, "共同设备 12 台", "可比 0/80", "不能据此认定合规或已修复", "待复验 4 项", "本次未结 6 项", "缺证 7 项", "偏差已变化", "ntp.servers")
}

func TestBaselineContextDisplay(t *testing.T) {
	t.Parallel()
	device, ref := strings.Repeat("d", 64), strings.Repeat("e", 64)
	finding := input{"rule": "iface.edge", "object_key": device, "finding_id": ref, "reason_code": "policy_mismatch", "open": true}
	doc := input{"operation": "baseline.findings", "status": "findings", "result": input{"assessment_ref": ref, "device_key": device, "evidence_ref": ref, "view": "compact", "rows": []input{finding}}}
	baselineOutput(t, doc, input{}, "评估引用 "+ref, "设备键 "+device, "证据引用 "+ref, "iface.edge")
	diagnosis := input{"finding": finding, "guidance": input{"purpose": "判断", "review_steps": []string{"核实策略", "核实例外"}, "possible_impact": "仅供参考", "raw": "hidden-raw"}, "runtime_review": input{"kind": "auxiliary", "operation": "netops.port.check", "purpose": "检查端口", "required_inputs": []string{"object_key", "runtime_id"}}}
	baselineOutput(t, input{"operation": "baseline.diagnose", "result": input{"rows": []input{diagnosis}}}, input{}, "对象键 "+device, "核实策略, 核实例外", "辅助核对 netops.port.check", "检查端口", "object_key, runtime_id")
}
