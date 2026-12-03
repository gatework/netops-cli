package netops

import (
	"cmp"
	"context"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
)

type operatorEnvironmentKey struct{}

// WithOperatorEnvironment fixes the environment for a linked invocation.
// An empty environment is the standalone default selected at server startup.
func WithOperatorEnvironment(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, operatorEnvironmentKey{}, name)
}

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command {
	root := (Runtime{}).commands()
	ncli.Configure(root)
	return root
}

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	r := Runtime{In: strings.NewReader(""), Out: out, Err: errOut}
	if name, ok := ctx.Value(operatorEnvironmentKey{}).(string); ok {
		r.operatorEnvironment = &name
		r.Environ = bootstrap.Environ(os.Environ())
		r.Environ["GATEWORK_ENVIRONMENT"] = cmp.Or(name, "default")
	}
	return r.Run(ctx, args)
}
