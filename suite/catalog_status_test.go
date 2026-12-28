package suite

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func TestLocalSuiteStatus(t *testing.T) {
	t.Parallel()
	root := &cobra.Command{Use: "netops"}
	root.PersistentFlags().Bool("json", false, "")
	root.AddCommand(StatusCommand("cli", func() ([]operator.Operation, error) { return cliCatalog(), nil }))
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"suite", "status", "--json"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema, Operation string
		Result            operator.CatalogStatus
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil || doc.Schema != term.OperationSchema || doc.Operation != "netops.suite.status" || doc.Result.View != "cli" || len(doc.Result.Operations) != len(cliCatalog()) {
		t.Fatal(err, doc.Operation, doc.Result.View)
	}
}
