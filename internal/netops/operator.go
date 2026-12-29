package netops

import (
	"cmp"
	"context"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

type operatorEnvironmentKey struct{}

// WithOperatorEnvironment fixes the environment for a linked invocation.
// An empty environment is the standalone default selected at server startup.
func WithOperatorEnvironment(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, operatorEnvironmentKey{}, name)
}

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command {
	root := (Runtime{linked: true}).commands()
	// The process version and retired save spelling are CLI-only.
	for _, path := range [][]string{{"backup", "save"}, {"version"}} {
		cmd, _, err := root.Find(path)
		if err == nil && cmd.Parent() != nil {
			cmd.Parent().RemoveCommand(cmd)
		}
	}
	ncli.Configure(root)
	return root
}

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	r := operatorRuntime(ctx)
	if r.operatorEnvironment == nil {
		r.Environ = bootstrap.Environ(os.Environ())
		if name := ncli.InvocationEnvironment(OperatorCommands, args, ""); name != "" {
			r.Environ["GATEWORK_ENVIRONMENT"] = name
		}
	}
	r.In, r.Out, r.Err = strings.NewReader(""), out, errOut
	return r.Run(ctx, args)
}

func operatorRuntime(ctx context.Context) Runtime {
	r := Runtime{linked: true}
	if name, ok := ctx.Value(operatorEnvironmentKey{}).(string); ok {
		r.operatorEnvironment = &name
		r.Environ = bootstrap.Environ(os.Environ())
		r.Environ["GATEWORK_ENVIRONMENT"] = cmp.Or(name, "default")
	}
	return r
}

type defaultsInput struct {
	Environment string `json:"environment,omitempty"`
}

// DefaultsOperation runs without Cobra, file discovery or device access.
func DefaultsOperation(op operator.Operation) operator.Operation {
	return operator.BindQuery(op, func(ctx context.Context, _ defaultsInput) (settingsResult, error) {
		r := operatorRuntime(ctx).withDefaults()
		return r.publicSettings(defaults(r.env()), bootstrap.SettingsFile{}), nil
	})
}
