package suite

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
)

func (r *pathReport) render(cmd *cobra.Command, doc input) error {
	var summary strings.Builder
	line := func(format string, values ...any) {
		summary.WriteString(term.SingleLine(fmt.Sprintf(format, values...)))
		summary.WriteByte('\n')
	}
	line("%s → %s  环境 %s  %v", r.Source, r.Destination, r.Environment, doc["status"])
	for _, ref := range r.Collections {
		line("  %s  采集 %s", ref.Module, ref.ID)
	}
	for _, record := range r.Wireless {
		for _, claim := range record.Candidates {
			line("无线接入  %s → AP %s  控制器 %s", record.Subject, claim.AP, claim.DeviceKey)
		}
	}
	if r.SWTele != nil {
		trace := r.SWTele.Trace
		line("交换路径  %s  %s", trace.Status, trace.Reason)
		for _, h := range trace.Hops {
			line("  %s  %s → %s  VLAN %d", h.Name, h.In, h.Out, h.VLAN)
		}
		for _, branch := range trace.FromBranches {
			line("  源端候选  %s %s  %s", branch.Access.Device, branch.Access.Interface, branch.Reason)
		}
		for _, branch := range trace.ToBranches {
			line("  目的端候选  %s %s  %s", branch.Access.Device, branch.Access.Interface, branch.Reason)
		}
		for _, branch := range trace.Routes {
			line("  路由分支  %s %s  %s", branch.Gateway.Device, branch.Gateway.Interface, branch.Stop.Reason)
		}
	}
	if r.Fabric != nil {
		trace := r.Fabric.Trace
		line("Fabric  %s  %s", trace.Mode, trace.Verdict)
		if len(trace.Hops) == 0 {
			for _, c := range r.Fabric.SourceCandidates.Attached {
				line("  源端候选  %s %s  VLAN %d  VNI %d", c.Switch, c.Port, c.VLAN, c.VNI)
			}
			for _, c := range r.Fabric.DestinationCandidates.Attached {
				line("  目的端候选  %s %s  VLAN %d  VNI %d", c.Switch, c.Port, c.VLAN, c.VNI)
			}
		}
		for _, h := range trace.Hops {
			line("  %s %s  %s  %s", h.Direction, h.Step, h.Verdict, h.Hint)
		}
		if len(trace.Spines) > 0 {
			line("  等价上联  %s", strings.Join(trace.Spines, ", "))
		}
	}
	for _, edge := range r.Junctions {
		line("已关联  %s  %s → %s  %s %s", edge.Endpoint, edge.Source, edge.Destination, edge.Device, edge.Interface)
	}
	if err := term.Printf(cmd.OutOrStdout(), "%s", summary.String()); err != nil {
		return err
	}
	return renderNotices(cmd, doc)
}
