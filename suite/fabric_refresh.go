package suite

import (
	"encoding/json"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// The preview and the re-computed answer use the same native documents as
// Fabric. Do not silently change the user's suite entry point or field mask.
func renderTaskRefresh(c *cobra.Command, doc input) error {
	var p struct {
		Environment, Task, Digest, Issue string
		Targets, Dimensions              []string
		Reference                        string `json:"context_ref"`
		Source                           string `json:"source_collection_id"`
		Workflow                         input
	}
	raw, err := json.Marshal(doc["result"])
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Task == "" {
		return operator.ErrArguments
	}
	if p.Workflow != nil {
		return renderSuiteWorkflow(c, input{"result": p.Workflow})
	}
	if p.Issue != "" {
		return term.Printf(c.OutOrStdout(), "补采结果待核  %s  请先核对采集回执和设备范围。\n", term.SingleLine(p.Issue))
	}
	args := []string{"netops", "evidence", "fabric.workflow.refresh", "--environment", p.Environment, "--context-ref", p.Reference, "--digest", p.Digest}
	fields, err := c.Flags().GetStringSlice("allow-field")
	if err != nil {
		return err
	}
	if len(fields) > 0 {
		args = append(args, "--allow-field", strings.Join(fields, ","))
	}
	return term.Printf(c.OutOrStdout(), "补采预览  尚未采集  %s  原批次 %s  %d 台设备\n设备引用  %s\n采集维度  %s\n核对范围并取得授权后执行  %s\n", p.Task, term.SingleLine(p.Source), len(p.Targets), strings.Join(p.Targets, "、"), strings.Join(p.Dimensions, "、"), term.ShellCommand(args))
}
