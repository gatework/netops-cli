package netops

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return (Runtime{}).commands() }

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return (Runtime{In: strings.NewReader(""), Out: out, Err: errOut}).Run(ctx, args)
}
