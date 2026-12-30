package suite

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/term"
)

func renderPathCandidates(line func(string, ...any), label, prefix string, candidates fabric.PathCandidates) {
	for _, c := range candidates.Attached {
		var flags []string
		for _, p := range []struct{ name, value string }{{"region", c.Region}, {"vrf", c.VRF}, {"vlan", strconv.Itoa(int(c.VLAN))}, {"vni", strconv.Itoa(int(c.VNI))}} {
			if p.value != "" && p.value != "0" {
				flags = append(flags, "--"+prefix+"-"+p.name, p.value)
			}
		}
		line("  %s候选  %s %s  %s", label, c.Switch, c.Port, term.ShellCommand(flags))
	}
	for _, c := range candidates.Remote {
		line("  %s远端学习  %s  区域 %s  VRF %s  VNI %d  VTEP %s", label, c.Switch, c.Region, c.VRF, c.VNI, c.VTEP)
	}
}

func explainLocationIssue(code string) string {
	switch code {
	case "scope_ambiguous":
		return "同一地址匹配多个转发域。请选择对应的区域、VRF 和 VNI 后重查，保留原环境与批次。"
	case "mac_binding_conflict":
		return "地址对应多个 MAC，请先核实终端身份。"
	case "routing_scope_incomplete":
		return "缺少转发域信息，请核对区域、VRF 和 VNI。"
	case "forwarding_evidence_missing":
		return "已观察到地址绑定，尚无同一设备、批次、转发域下的转发证据。"
	case "no_published_location":
		return "当前范围没有可用的终端位置，请核对地址和所选批次。不能据此判定离线。"
	case "environment_missing":
		return "当前环境没有可用观测，请核对环境和已发布批次。"
	}
	if strings.HasPrefix(code, "stale_") {
		return "观测已过期，不能代表当前状态。"
	}
	return explainGap(code)
}

func renderIssue(code string) string {
	return fmt.Sprintf("待核  %s（%s）", locationIssue(code), term.SingleLine(code))
}

// Only reuse the public, field-filtered observations. A maintenance port can
// report unrelated IPs and MACs, so each suggested lookup stands alone.
func renderSuiteWorkflow(c *cobra.Command, doc input) error {
	w := c.OutOrStdout()
	if err := fabric.RenderWorkflow(w, doc); err != nil {
		return err
	}
	var report struct {
		Task       string `json:"task"`
		Collection string `json:"collection_id"`
		Scope      struct{ Environment, Region string }
		Access     []struct{ IPs, MACs []string }
	}
	raw, err := json.Marshal(doc["result"])
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &report); err != nil {
		return err
	}
	if report.Task != "impact" {
		return nil
	}
	if report.Scope.Environment != "" && report.Collection != "" {
		seen := map[string]bool{}
		for _, port := range report.Access {
			for _, address := range slices.Concat(port.IPs, port.MACs) {
				value, err := endpointAddress("target", address)
				if err != nil || seen[value] || len(seen) >= 3 {
					continue
				}
				seen[value] = true
				args := []string{"netops", "locate", value, "--environment", report.Scope.Environment, "--collection", report.Collection}
				if report.Scope.Region != "" {
					args = append(args, "--region", report.Scope.Region)
				}
				if err := term.Printf(w, "按原批次核对终端  %s\n", term.ShellCommand(args)); err != nil {
					return err
				}
			}
		}
	}
	return term.Printf(w, "业务影响待核。单个地址用 netops locate，原批次仅核对位置。确认业务两端后，在同一环境用 netops path 源地址 目的地址 查询当前路径、登记和监控线索。\n")
}
