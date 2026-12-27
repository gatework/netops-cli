package suite_test

import (
	"slices"
	"testing"

	bam "github.com/gatework/bam-cli/operator"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

// Changes to the BAM catalog must propagate without a second list of writable
// commands or a suite handler that can execute a handoff on the operator's behalf.
func TestBAMOperatorRoutes(t *testing.T) {
	t.Parallel()
	registry, err := operator.NewRegistry(suite.Operations())
	if err != nil {
		t.Fatal(err)
	}
	var add, resume bool
	for _, route := range bam.Operations() {
		if route.Effect != "operator_cli" || route.ID == "bam.change.apply" {
			continue
		}
		var args map[string]any
		var operand string
		switch route.ID {
		case "bam.host":
			add = true
			operand = "node.example.test"
			args = map[string]any{"domain": operand, "view": int64(10), "target": "192.0.2.0/24"}
		case "bam.host.add":
			add = true
			operand = "node.example.test"
			args = map[string]any{"domain": operand, "view": int64(10), "network": "192.0.2.0/24", "next": true}
		case "bam.host.resume":
			resume = true
			operand = "00112233445566778899aabbccddeeff"
			args = map[string]any{"execution-id": operand}
		}
		doc, err := registry.Call(t.Context(), route.ID, args, nil)
		if err != nil || doc["status"] != "requires_operator" {
			t.Fatalf("%s: %v %v", route.ID, doc, err)
		}
		result, _ := doc["result"].(map[string]any)
		argv, _ := result["cli"].([]string)
		if len(argv) == 0 || argv[0] != "bam" || operand != "" && (!slices.Contains(argv, operand) || slices.Contains(argv, "--apply=true")) {
			t.Fatalf("%s: %v", route.ID, argv)
		}
	}
	if !add || !resume {
		t.Fatal("missing BAM host add or resume operator route")
	}
}
