// Command netops assembles the network operations CLI.
package main

import (
	"context"
	"os"

	"github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/cli"
)

func main() {
	os.Exit(ncli.RunProcess(func(ctx context.Context) int {
		return (netops.Runtime{Extend: suite.Register}).Run(ctx, os.Args[1:])
	}))
}
