package main

import (
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	bam "github.com/gatework/bam-cli/command"
	baseline "github.com/gatework/baseline/command"
	fabric "github.com/gatework/fabric/command"
	firemon "github.com/gatework/firemon/command"
	"github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/v2/cli"
	swtele "github.com/gatework/swtele/command"
	wireless "github.com/gatework/wireless/command"
)

type entry func([]string) int

var domains = []struct {
	name, summary string
	main          entry
	tree          func() *cobra.Command
}{
	{"swtele", "交换网络拓扑、端口、冗余与维护影响评估", swtele.MainSuite, switchCommands},
	{"fabric", "数据中心 Fabric 采集与一致性检查", fabric.Main, fabric.Commands},
	{"wireless", "无线控制器、AP 和终端诊断", wireless.SuiteMain, wireless.SuiteCommands},
	{"baseline", "配置基线核验和审阅", runBaseline, baseline.Commands},
	{"firemon", "防火墙策略检查和变更管理", firemon.Main, firemon.Commands},
	{"bam", "地址、DNS 和 DHCP 管理", bam.Main, bam.Commands},
}

// The suite also builds against SWTele releases that predate SuiteCommands.
func switchCommands() *cobra.Command {
	root := swtele.Commands()
	ncli.SetHelpProgram(root, "netops", "swtele")
	return root
}

func runBaseline(args []string) int {
	return baseline.MainWithClock(args, suite.InspectClockPair)
}

// Route before bootstrap so only the selected command binds its settings,
// logging, signal handling and machine output. Never dispatch through PATH.
func route(args []string) (entry, []string) {
	if len(args) == 1 && args[0] == bam.WorkerArgument {
		return bam.Main, args
	}
	i := firstOperand(args)
	if i >= len(args) {
		return nil, nil
	}
	return routeDomain(args[:i], args[i:])
}

// Resolve global flag arity from the real root, without executing Cobra or
// reading user settings. Unknown options and "--" belong to the root parser.
func firstOperand(args []string) int {
	if len(args) == 0 || !strings.HasPrefix(args[0], "-") {
		return 0
	}
	flags := (netops.Runtime{}).Commands().PersistentFlags()
	flags.SetOutput(io.Discard)
	flags.SetInterspersed(false)
	if err := flags.Parse(args); err != nil || flags.ArgsLenAtDash() >= 0 {
		return len(args)
	}
	return len(args) - flags.NArg()
}

func evidenceAction(args []string) bool {
	if args[0] != "evidence" {
		return false
	}
	tail := args[1:]
	i := firstOperand(tail)
	return i < len(tail) && slices.Contains([]string{"list", "show", "verify", "rebuild"}, tail[i])
}

func routeDomain(prefix, args []string) (entry, []string) {
	help := args[0] == "help" && len(args) > 1
	if help {
		args = args[1:]
	}
	var run entry
	tail := args
	if evidenceAction(args) {
		run = swtele.MainSuite
	} else {
		for _, domain := range domains {
			if domain.name == args[0] {
				run, tail = domain.main, args[1:]
				break
			}
		}
	}
	if run == nil {
		return nil, nil
	}
	out := slices.Concat(prefix, tail)
	// Let SWTele choose its landing view. A non-nil empty slice prevents
	// older Cobra callers from reusing os.Args (including the domain name).
	if !help && len(out) == 0 && args[0] == "swtele" {
		return run, []string{}
	}
	if help || len(out) == 0 {
		out = append(out, "--help")
	}
	return run, out
}

func registerCommands(root *cobra.Command) {
	suite.RegisterProgram(root, os.Args[0])
	root.AddCommand(suite.ScheduleCommand())
	for _, domain := range domains {
		// Dispatch has already happened. These entries are metadata for
		// top-level help and completion and cannot bootstrap a second CLI.
		root.AddCommand(&cobra.Command{
			Use: domain.name + " [命令]", Short: domain.summary, GroupID: "domains",
			RunE: func(*cobra.Command, []string) error {
				return ncli.ErrUsage
			},
		})
	}
	if c, _, err := root.Find([]string{"evidence"}); err == nil {
		c.Example += "\n  netops evidence list --json\n  netops evidence verify --collection-id ID\n  netops evidence rebuild --collection-id ID --dry-run"
	}
}

// Expand the same linked roots used by route without executing a second process.
func discoveryTree() *cobra.Command {
	root := ncli.DiscoveryTree((netops.Runtime{Extend: registerCommands}).Commands())
	for _, d := range domains {
		placeholder, _, _ := root.Find([]string{d.name})
		root.RemoveCommand(placeholder)
		sub := ncli.DiscoveryTree(d.tree())
		sub.Use = d.name
		sub.Short = d.summary
		sub.GroupID = "domains"
		root.AddCommand(sub)
		if d.name == "swtele" {
			dst, _, _ := root.Find([]string{"evidence"})
			source, _, err := ncli.DiscoveryTree(d.tree()).Find([]string{"evidence"})
			if err == nil && source.Name() == "evidence" {
				for _, c := range source.Commands() {
					if evidenceAction([]string{"evidence", c.Name()}) {
						dst.AddCommand(c)
					}
				}
			}
		}
	}
	return root
}
