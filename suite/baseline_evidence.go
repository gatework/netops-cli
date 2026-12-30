package suite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

type comparisonCoverage struct {
	Total, Comparable, Unpaired, Unverified int
	PolicyChanged                           int `json:"policy_changed"`
	ScopeChanged                            int `json:"scope_changed"`
}

func (c *comparisonCoverage) render(b *strings.Builder) {
	if c == nil {
		return
	}
	fmt.Fprintf(b, "设备检查项　可比 %d/%d　未配对 %d　未核验 %d　策略变化 %d　范围变化 %d\n", c.Comparable, c.Total, c.Unpaired, c.Unverified, c.PolicyChanged, c.ScopeChanged)
	if c.Comparable == 0 {
		fmt.Fprintln(b, "没有可比较的检查项，不能据此认定合规或已修复。")
	}
}

// The registry has already validated the provider result. Use only the public
// projection, including when displaying an incomplete or historical assessment.
type baselineDisplay struct {
	Operation, Status string
	Issues            []struct{ Code string }
	Evidence          []any
	Actions           []struct {
		Operation string
		Arguments input
	} `json:"next_actions"`
	Result *struct {
		DeviceKey     string `json:"device_key"`
		Matches       int
		View          string
		AssessmentRef string `json:"assessment_ref"`
		EvidenceRef   string `json:"evidence_ref"`
		Invalid       int
		Scope         *struct {
			Common      int                 `json:"common_devices"`
			Added       int                 `json:"added_devices"`
			Absent      int                 `json:"absent_devices"`
			Unverified  int                 `json:"identity_unverified"`
			DeviceRules *comparisonCoverage `json:"device_rules"`
		}
		Rows, Collections, Members []input
		Collection                 string `json:"collection_id"`
		Snapshot                   string `json:"snapshot_id"`
		Summary                    *struct {
			Devices, Open, Waived, Gaps            int
			New, Persistent, Incomparable, Pending int
			ObservedPass                           int                 `json:"observed_pass"`
			Changed                                int                 `json:"policy_changed"`
			PriorOpen                              int                 `json:"prior_open"`
			AfterOpen                              int                 `json:"after_open"`
			DeviceRules                            *comparisonCoverage `json:"device_rules"`
			Coverage                               *struct {
				Assessed, Passed, Incomplete, Unsupported int
				ReferenceOnly                             int `json:"reference_only_devices"`
				Unchecked                                 int `json:"original_unchecked_devices"`
			}
		}
		Total    *int
		Offset   int
		Next     int    `json:"next_offset"`
		Before   string `json:"next_before"`
		Revision string
	}
}

func renderBaselineEvidence(w io.Writer, doc, args input, ops []operator.Operation) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	var v baselineDisplay
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return err
	}

	var b strings.Builder
	fmt.Fprintln(&b, term.SingleLine(v.Operation), baselineLabel(v.Status))
	v.renderSummary(&b)
	for _, i := range v.Issues {
		fmt.Fprintln(&b, "提示", baselineLabel(i.Code))
	}
	if v.Result != nil {
		if err := v.renderResult(&b); err != nil {
			return err
		}
	}
	if err := v.renderProofs(&b); err != nil {
		return err
	}
	v.renderHints(&b, args, ops)
	_, err = io.WriteString(w, b.String())
	return err
}

func (v *baselineDisplay) renderSummary(b *strings.Builder) {
	if v.Result == nil || v.Result.Summary == nil || v.Operation == "baseline.rules" || v.Operation == "baseline.report.list" {
		return
	}
	s := v.Result.Summary
	if v.Operation == "baseline.risk.compare" {
		if scope := v.Result.Scope; scope != nil {
			fmt.Fprintf(b, "共同设备 %d 台　新增 %d 台　缺席 %d 台　身份未核验 %d 台\n", scope.Common, scope.Added, scope.Absent, scope.Unverified)
			scope.DeviceRules.render(b)
		}
		fmt.Fprintf(b, "新增 %d 项　持续 %d 项　观测通过 %d 项　策略变化 %d 项　豁免 %d 项　不可比 %d 项　缺证 %d 项\n", s.New, s.Persistent, s.ObservedPass, s.Changed, s.Waived, s.Incomparable, s.Gaps)
		fmt.Fprintf(b, "原未结 %d 项　本次未结 %d 项　待复验 %d 项。观测通过不能用于销项。\n", s.PriorOpen, s.AfterOpen, s.Pending)
		return
	}
	s.DeviceRules.render(b)
	fmt.Fprintf(b, "设备 %d 台　未结 %d 项　已豁免 %d 项　证据缺口 %d 项\n", s.Devices, s.Open, s.Waived, s.Gaps)
	if c := s.Coverage; c != nil {
		fmt.Fprintf(b, "设备检查项　已评估 %d　通过 %d　不完整 %d　不支持 %d　仅供参考 %d 台　原件未核验 %d 台\n", c.Assessed, c.Passed, c.Incomplete, c.Unsupported, c.ReferenceOnly, c.Unchecked)
		if c.Assessed == 0 {
			fmt.Fprintln(b, "没有已评估的设备检查项，不能据此认定合规。")
		}
	}
}

func (v *baselineDisplay) renderResultRefs(b *strings.Builder) {
	p := v.Result
	if p.Collection != "" {
		fmt.Fprintln(b, "采集批次", term.SingleLine(p.Collection))
	}
	if p.Snapshot != "" {
		fmt.Fprintln(b, "快照", term.SingleLine(p.Snapshot))
	}
	if p.AssessmentRef != "" {
		fmt.Fprintln(b, "评估引用", term.SingleLine(p.AssessmentRef))
	}
	if p.View == "compact" {
		if p.DeviceKey != "" {
			fmt.Fprintln(b, "设备键", term.SingleLine(p.DeviceKey))
		}
		if p.EvidenceRef != "" {
			fmt.Fprintln(b, "证据引用", term.SingleLine(p.EvidenceRef))
		}
	}
}

func (v *baselineDisplay) renderResult(b *strings.Builder) error {
	v.renderResultRefs(b)
	p := v.Result
	rows := p.Rows
	switch v.Operation {
	case "baseline.report.list":
		if p.Invalid > 0 {
			fmt.Fprintf(b, "另有 %d 份无效报告，未列为可用证据。\n", p.Invalid)
		}
	case "baseline.device.resolve":
		if p.DeviceKey != "" {
			fmt.Fprintln(b, "设备键", term.SingleLine(p.DeviceKey))
		} else {
			fmt.Fprintln(b, "匹配设备", p.Matches, "台")
		}
		return nil
	case "baseline.members":
		rows = p.Members
	case "baseline.collections":
		rows = p.Collections
	case "baseline.refresh.one":
		return nil
	}
	if len(rows) == 0 {
		fmt.Fprintln(b, "本页无记录")
		return nil
	}
	if p.Total != nil {
		fmt.Fprintf(b, "第 %d–%d 条，共 %d 条\n", p.Offset+1, p.Offset+len(rows), *p.Total)
	}
	switch v.Operation {
	case "baseline.standard.explain":
		renderRequirement(b, rows[0])
		return nil
	case "baseline.finding.repair_preview":
		renderRepair(b, rows[0])
		return nil
	case "baseline.diagnose":
		renderRequirement(b, rows[0])
		renderDiagnosis(b, rows[0])
		return nil
	}
	cols := baselineColumns[v.Operation]
	if v.Operation == "baseline.findings" && rows[0]["group_by"] != nil {
		cols = baselineColumns["baseline.groups"]
	}
	if p.View == "compact" {
		cols = slices.DeleteFunc(slices.Clone(cols), func(c baselineColumn) bool {
			return c.key == "device_key" && p.DeviceKey != "" || c.key == "evidence_ref" && p.EvidenceRef != ""
		})
	}
	t := term.NewTable(columnTitles(cols)...)
	for _, r := range rows {
		cells := make([]string, len(cols))
		for i, col := range cols {
			cells[i] = baselineCell(r, col.key)
		}
		t.Add(cells...)
	}
	_, err := t.Render(b, 0)
	return err
}

func renderBaselineFact(b *strings.Builder, fact input) {
	fmt.Fprintln(b, "核查项", baselineCell(fact, "property"), "　期望", baselineCell(fact, "expected"), "　实际", baselineCell(fact, "observed"))
	if n, ok := fact["binding_count"].(json.Number); ok {
		fmt.Fprintf(b, "同一认证域问题涉及 %s 个绑定\n", n)
	}
	endpoint, ok := fact["endpoint"].(input)
	if !ok {
		return
	}
	position, posOK := endpoint["position"].(json.Number)
	count, countOK := endpoint["same_host_count"].(json.Number)
	if !posOK || !countOK {
		return
	}
	fmt.Fprintf(b, "策略端点第 %s 项　同地址观测 %s 项", position, count)
	if n, err := count.Int64(); err == nil && n > 1 {
		fmt.Fprint(b, "　需核对各项关联关系")
	} else if count == "1" {
		labels := map[string]string{"port": "端口", "vrf": "VRF", "source": "源接口"}
		var names []string
		dimensions, _ := endpoint["differences"].([]any)
		for _, dim := range dimensions {
			if id, ok := dim.(string); ok && labels[id] != "" {
				names = append(names, labels[id])
			}
		}
		if len(names) > 0 {
			fmt.Fprint(b, "　差异项 ", strings.Join(names, "、"))
		}
	}
	fmt.Fprintln(b)
}

func renderDiagnosis(b *strings.Builder, r input) {
	f, _ := r["finding"].(input)
	fmt.Fprintln(b, "问题", baselineCell(f, "rule"), baselineCell(f, "severity"), baselineCell(f, "open"), baselineCell(f, "reason_code"))
	fmt.Fprintln(b, "问题标识", term.SingleLine(property(f, "finding_id")))
	if key := property(f, "object_key"); key != "" {
		fmt.Fprintln(b, "对象键", term.SingleLine(key))
	}
	fmt.Fprintln(b, "对象类型", baselineCell(r, "object_kind"), "　证据完整", baselineCell(r, "evidence_complete"))
	if fact, ok := r["fact"].(input); ok {
		renderBaselineFact(b, fact)
	} else {
		fmt.Fprintln(b, "缺少可展示的结构化事实，请复核原始证据。")
	}
	if lines := baselineCell(r, "lines"); lines != "" {
		fmt.Fprint(b, "配置行 ", lines)
		if n := baselineCell(r, "additional_lines"); n != "" {
			fmt.Fprint(b, "，另有 ", n, " 行")
		}
		fmt.Fprintln(b)
	}
	if g, ok := r["guidance"].(input); ok {
		fmt.Fprintln(b, "检查目的", baselineValue(g["purpose"]))
		fmt.Fprintln(b, "可能影响", baselineValue(g["possible_impact"]))
		fmt.Fprintln(b, "排查步骤", baselineValue(g["review_steps"]))
		fmt.Fprintln(b, "复验条件", baselineValue(g["verification"]))
	}
	if review, ok := r["runtime_review"].(input); ok {
		fmt.Fprintln(b, "运行复核", baselineCell(r, "runtime_review"), baselineValue(review["purpose"]))
		if inputs := baselineValue(review["required_inputs"]); inputs != "" {
			fmt.Fprintln(b, "所需输入", inputs)
		}
	}
	if digest := property(r, "policy_sha256"); digest != "" {
		fmt.Fprintln(b, "策略摘要", term.SingleLine(digest))
	}
}

// Replay operations emit reference strings. Atomic assessments also include
// provenance, and a report-only source cannot establish independent verification.
func (v *baselineDisplay) renderProofs(b *strings.Builder) error {
	if len(v.Evidence) == 0 {
		return nil
	}
	t := term.NewTable("证据引用", "角色", "来源", "记录时间", "时间依据", "来源核验")
	for _, e := range v.Evidence {
		switch r := e.(type) {
		case string:
			fmt.Fprintln(b, "证据引用", term.SingleLine(r))
		case input:
			verification := "未核验"
			if r["report_only"] == true {
				verification = "仅报告"
			} else if r["source_verified"] == true {
				verification = "已核验"
			}
			t.Add(baselineCell(r, "ref"), baselineCell(r, "role"), baselineCell(r, "source"), baselineCell(r, "observed_at"), baselineCell(r, "time_basis"), verification)
		}
	}
	if t.Len() == 0 {
		return nil
	}
	_, err := t.Render(b, 0)
	return err
}

// Rebuild continuations with the original local arguments. Providers never
// echo local report paths. A page may be smaller than the requested limit.
func (v *baselineDisplay) renderHints(b *strings.Builder, args input, ops []operator.Operation) {
	p := v.Result
	bindEvidenceReads(ops)
	emit := func(title, id string, in input) {
		op, err := lookup(ops, id)
		if err != nil || op.Effect != "read" {
			return
		}
		in = maps.Clone(in)
		if env := property(args, "environment"); env != "" {
			in["environment"] = env
		}
		argv, err := op.CommandLine(in)
		if err != nil {
			return
		}
		// The shared renderer targets structured clients. Keep these links in text mode.
		argv = slices.DeleteFunc(argv, func(a string) bool { return a == "--json" })
		fmt.Fprintln(b, title, term.ShellCommand(argv))
	}
	diagnosis := false
	for _, a := range v.Actions {
		switch {
		case a.Arguments == nil:
			continue
		case a.Operation == "baseline.diagnose" && v.Operation == "baseline.findings":
			emit("诊断首项", a.Operation, a.Arguments)
			diagnosis = true
		case a.Operation != v.Operation:
			emit("下一步", a.Operation, a.Arguments)
		case a.Operation == "baseline.findings" && a.Arguments["group_ref"] != nil && a.Arguments["offset"] == nil:
			emit("查看首组", a.Operation, a.Arguments)
		}
	}
	if !diagnosis && args["patrol_ref"] == nil {
		if in := v.localDiagnosis(args, ops); in != nil {
			emit("诊断首项", "baseline.diagnose", in)
		}
	}
	if p != nil && (p.Next > 0 || p.Before != "") {
		next := maps.Clone(args)
		if p.Next > 0 {
			next["offset"] = p.Next
			if p.Revision != "" {
				next["revision"] = p.Revision
			}
		} else {
			next["before"] = p.Before
		}
		emit("下一页", v.Operation, next)
	}
}

// A local report path is withheld from actions. Reconstruct that
// private continuation on the CLI, including compact-page references.
func (v *baselineDisplay) localDiagnosis(args input, ops []operator.Operation) input {
	p := v.Result
	if p == nil || v.Operation != "baseline.findings" || len(p.Rows) == 0 || p.Rows[0]["finding_id"] == nil {
		return nil
	}
	row := p.Rows[0]
	key := property(row, "device_key")
	if key == "" {
		key = p.DeviceKey
	}
	in := input{"finding_id": row["finding_id"], "device_key": key}
	op, _ := lookup(ops, "baseline.diagnose")
	props, _ := op.InputSchema["properties"].(input)
	for _, k := range []string{"report", "report_ref", "collection_id", "snapshot_id", "rule", "assessment_ref"} {
		if x, ok := args[k]; ok && props[k] != nil {
			in[k] = x
		}
	}
	if p.AssessmentRef != "" {
		in["assessment_ref"] = p.AssessmentRef
	}
	return in
}

func renderRequirement(b *strings.Builder, row input) {
	rule, _ := row["requirement"].(input)
	if rule == nil {
		return
	}
	if id := property(row, "rule"); id != "" {
		fmt.Fprintln(b, "规则", term.SingleLine(id))
	}
	if digest := property(row, "standard_sha256"); digest != "" {
		fmt.Fprintln(b, "正式标准摘要", term.SingleLine(digest))
	}
	fmt.Fprintln(b, "规则启用", baselineValue(rule["enabled"]), "　严重度", baselineCell(rule, "severity"))
	params, _ := rule["parameters"].([]any)
	for _, raw := range params {
		p, _ := raw.(input)
		fmt.Fprint(b, "  ", baselineValue(p["name"]), " ", baselineValue(p["value"]), "  来源 ", baselineValue(p["source"]))
		if p["layer"] != nil {
			fmt.Fprint(b, "  命中层 ", baselineValue(p["layer"]))
		}
		fmt.Fprintln(b)
	}
}

func renderRepair(b *strings.Builder, row input) {
	renderRequirement(b, row)
	if fact, ok := row["fact"].(input); ok {
		renderBaselineFact(b, fact)
	}
	states := map[string]string{"independent": "可独立审阅", "coupled": "需选择全部关联问题",
		"needs_input": "待补充目标", "manual_design": "需人工设计", "blocked": "已阻止规划"}
	state := property(row, "state")
	fmt.Fprintln(b, "整改评估", term.Dash(states[state]), baselineCell(row, "reason_code"))
	fmt.Fprintln(b, "影响", baselineValue(row["impact"]))
	for _, f := range []baselineColumn{
		{"问题标识", "finding_id"}, {"目标", "change_kind"}, {"必须确认", "required_findings"},
		{"范围摘要", "scope_sha256"}, {"复验", "verification"}, {"回退", "rollback"},
	} {
		if value := baselineValue(row[f.key]); value != "" {
			fmt.Fprintln(b, f.title, value)
		}
	}
	fmt.Fprintln(b, "仅供审阅，未保存计划或连接设备。")
}
