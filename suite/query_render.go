package suite

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
)

// Paging and follow-ups are derived from this read. Do not re-resolve the
// default environment, infer uniqueness from one page, or join two batches.
func (d *taskResult) renderQuery(c *cobra.Command, in, doc input, program string) error {
	if machine(c) {
		return writeOperation(c, doc)
	}
	out := dutyOutput{program: program}
	mode := "本地观测"
	if id := property(in, "collection"); id != "" {
		mode = "历史回放 " + term.SingleLine(id)
	}
	if c.Name() == "locate" {
		fmt.Fprintf(&out, "终端定位  %s  ", term.SingleLine(property(in, "target")))
	} else {
		out.WriteString("设备检查  ")
	}
	fmt.Fprintf(&out, "环境 %s  %s  共 %d 条\n", term.SingleLine(d.environment), mode, d.total)
	if filters := queryFilters(in); len(filters) > 0 {
		fmt.Fprintf(&out, "筛选  %s\n", term.ShellCommand(filters))
	}
	switch {
	case len(d.rows) == 0 && d.total > 0:
		out.WriteString("本页无记录，返回第一页查看。\n")
		out.hint("第一页", d.queryArgs(c.Name(), in, 0))
	case d.total == 0 && c.Name() == "check":
		out.WriteString("所选范围没有可用评估，不能据此判定设备健康。\n")
	default:
		for _, row := range d.rows {
			out.WriteString(queryRow(row) + "\n")
		}
		if c.Name() == "locate" {
			d.locationHints(&out, in)
		}
		page, _ := doc["pagination"].(input)
		if next, ok := page["next_offset"].(int); ok {
			out.hint("下一页", d.queryArgs(c.Name(), in, next))
		}
	}
	if _, err := io.WriteString(c.OutOrStdout(), out.String()); err != nil {
		return err
	}
	return renderNotices(c, doc)
}

func queryRow(row input) string {
	fields := []string{}
	for _, k := range []string{"module", "device_id", "site", "subject", "kind", "location", "vlan", "region", "vrf", "vni", "observed_at", "rule", "severity", "status", "collection_id"} {
		value := safeField(row[k])
		if value == "" {
			continue
		}
		switch k {
		case "collection_id":
			value = "批次 " + value
		case "site":
			value = "站点 " + value
		case "vlan":
			value = "VLAN " + value
		case "region":
			value = "区域 " + value
		case "vrf", "vni":
			value = strings.ToUpper(k) + " " + value
		case "kind":
			value = cmp.Or(map[string]string{"wireless_association": "关联 AP", "registration": "地址登记", "arp_binding": "ARP 绑定", "mac_forwarding_port": "MAC 学习口", "evpn_mac_ip": "EVPN 绑定"}[value], value)
		case "status":
			value = cmp.Or(map[string]string{"fail": "规则命中", "pass": "通过", "unassessed": "未评估"}[value], value)
		}
		fields = append(fields, term.SingleLine(value))
	}
	if key := safeField(row["device_key"]); row["module"] == "fabric" && key != "" {
		fields = append(fields, "设备 "+term.SingleLine(key))
	}
	if row["stale"] == true {
		fields = append(fields, "时效待核")
	}
	if row["incomplete"] == true {
		fields = append(fields, "仅供核查")
	}
	return strings.Join(fields, "  ")
}

func (d *taskResult) queryArgs(name string, in input, offset int) []string {
	args := []string{name}
	if name == "locate" {
		args = append(args, property(in, "target"))
	}
	args = append(args, "--environment", d.environment)
	if id := property(in, "collection"); id != "" {
		args = append(args, "--collection", id)
	}
	args = append(args, queryFilters(in)...)
	return append(args, "--limit", strconv.Itoa(d.limit), "--offset", strconv.Itoa(offset))
}

func queryFilters(in input) []string {
	var args []string
	for _, k := range []string{"site", "vlan", "region", "vrf", "vni"} {
		if v := safeField(in[k]); v != "" {
			args = append(args, "--"+k, v)
		}
	}
	for _, k := range []string{"select", "exclude"} {
		list, _ := in[k].([]string)
		for _, v := range list {
			args = append(args, "--"+k, v)
		}
	}
	return args
}

type dutyOutput struct {
	strings.Builder
	program string
}

func (out *dutyOutput) hint(title string, args []string) {
	args = append([]string{out.program}, args...)
	// ShellCommand escapes controls for display. If doing so would change a
	// filter or ID, the displayed command would no longer be an exact replay.
	if slices.ContainsFunc(args, func(arg string) bool { return arg != term.SingleLine(arg) }) {
		return
	}
	fmt.Fprintf(out, "%s  %s\n", title, term.ShellCommand(args))
}

func (d *taskResult) locationHints(out *dutyOutput, in input) {
	target := property(in, "target")
	ambiguous := slices.ContainsFunc(d.issues, func(i input) bool { return i["code"] == "scope_ambiguous" })
	if ambiguous {
		// The resolver has already checked scope, freshness and authorization.
		for _, action := range d.next {
			if args, ok := action["arguments"].(input); ok && action["operation"] == "netops.locate" {
				out.hint("限定范围", d.queryArgs("locate", args, 0))
			}
		}
		return
	}
	if in["site"] != nil || in["vlan"] != nil || in["region"] != nil || in["vrf"] != nil || in["vni"] != nil {
		return
	}
	if d.total > 1 && slices.ContainsFunc(d.rows, func(r input) bool { return r["kind"] == "wireless_association" }) {
		out.WriteString("位置记录可能来自不同控制器或批次，请核实关联后再判断接入点。\n")
	}
	normalized, _ := endpointAddress("target", target)
	seen := map[string]bool{}
	for _, row := range d.rows {
		id := property(row, "collection_id")
		if row["kind"] != "wireless_association" || row["module"] != "wireless" || row["subject"] != normalized || seen[id] || id == "" || strings.ContainsAny(id, "= \t\r\n") {
			continue
		}
		seen[id] = true
		out.hint("复核同批无线接入", []string{"diagnose", target, "--environment", d.environment, "--collection", "wireless=" + id})
	}
	if property(in, "collection") == "" && len(seen) == 0 && d.total > 0 {
		out.hint("查看本地接入诊断", []string{"diagnose", target, "--environment", d.environment})
	}
}
