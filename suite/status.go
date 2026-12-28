package suite

import (
	"maps"
	"slices"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

// StatusCommand inspects a caller-selected catalog without dispatching any of
// its handlers. The executable owns the projection and the --json flag.
func StatusCommand(view string, operations func() ([]operator.Operation, error)) *cobra.Command {
	group := &cobra.Command{Use: "suite", Short: "查看套件构建和能力"}
	status := &cobra.Command{Use: "status", Short: "查看实际链接的模块和此入口的契约", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		ops, err := operations()
		if err != nil {
			return err
		}
		if _, err := operator.NewRegistry(ops); err != nil {
			return err
		}
		report, err := operator.InspectCatalog(view, ops)
		if err != nil {
			return err
		}
		if v := ncli.Version(); report.Main != "" && v != "(devel)" && report.Modules[report.Main] == "local" {
			report.Modules[report.Main] = v
		}
		if machine(c) {
			doc := newOutcome("suite.status").document()
			doc["result"] = report
			return writeOperation(c, doc)
		}
		c.Printf("%s  %s  %d 项操作\n", report.View, report.Toolchain, len(report.Operations))
		for _, path := range slices.Sorted(maps.Keys(report.Modules)) {
			c.Printf("%s  %s\n", path, report.Modules[path])
		}
		for _, op := range report.Operations {
			c.Printf("%s  %s\n", op.ID, op.Effect)
		}
		return nil
	}}
	ncli.SetResultSchema(status, "netops.suite.status.v1")
	group.AddCommand(status)
	return group
}
