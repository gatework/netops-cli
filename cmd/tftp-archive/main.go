// Command tftp-archive runs the dedicated v3 archive worker.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops-cli/internal/archive"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

func main() {
	os.Exit(ncli.RunProcess(func(ctx context.Context) int {
		return run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	}))
}

func run(ctx context.Context, args []string, in io.ReadCloser, out, diagnostics io.Writer) int {
	var dir, recoverFile string
	root := &cobra.Command{Use: "tftp-archive", Short: "核验 TFTP 上传，向 netops 返回归档回执", Long: "通过标准输入和输出处理 v3 归档协议。恢复固定文件名之前，请确认所有上传均已停止。",
		Example: "  tftp-archive --version\n  tftp-archive --root /srv/tftp --recover switch.cfg",
		Version: fmt.Sprintf("%s (archive protocol %d)", ncli.Version(), archive.Version), SilenceUsage: true, SilenceErrors: true,
		Args: func(c *cobra.Command, args []string) error {
			if err := cobra.NoArgs(c, args); err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			return nil
		},
		RunE: func(c *cobra.Command, _ []string) error {
			if c.Flags().Changed("json") {
				return fmt.Errorf("%w: --json 仅用于 --help", ncli.ErrUsage)
			}
			if len(args) == 0 {
				return c.Help()
			}
			if !filepath.IsAbs(dir) {
				return fmt.Errorf("%w: --root 需要专用接收目录的绝对路径", ncli.ErrUsage)
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			if recoverFile != "" {
				return archive.Recover(ctx, dir, recoverFile)
			}
			stop := context.AfterFunc(ctx, func() { _ = in.Close() })
			defer stop()
			return archive.Serve(ctx, dir, c.InOrStdin(), c.OutOrStdout())
		}}
	root.Flags().StringVar(&dir, "root", "", "专用 TFTP 接收目录的绝对路径")
	root.Flags().StringVar(&recoverFile, "recover", "", "解除给定文件名的上传隔离")
	root.Flags().BoolP("help", "h", false, "显示归档协议和恢复操作的帮助")
	root.Flags().Bool("json", false, "仅与 --help 一起使用，显示机器可读帮助")
	root.Flags().Bool("version", false, "显示软件版本和归档协议版本")
	root.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	root.SetFlagErrorFunc(func(_ *cobra.Command, e error) error { return fmt.Errorf("%w: %w", ncli.ErrUsage, e) })
	if ncli.DiscoveryRequest(args) {
		return ncli.Discover(ctx, root, args, out, diagnostics)
	}
	root.SetArgs(args)
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(diagnostics)
	// Only help uses the operation envelope. Archive traffic must stay
	// byte-for-byte compatible with the v3 stdin/stdout protocol.
	if slices.Contains(args, "--json") && (slices.Contains(args, "--help") || slices.Contains(args, "-h")) {
		output := term.NewCommandOutput(out)
		root.SetOut(output)
		_, err := ncli.Execute(term.WithRequest(ctx), root)
		if err != nil {
			fmt.Fprintln(diagnostics, err)
			return ncli.ExitCode(err)
		}
		code := term.ExitOK
		output.Finish(&code)
		return code
	}
	_, err := ncli.Execute(ctx, root)
	if err != nil {
		if errors.Is(err, ncli.ErrUsage) {
			fmt.Fprintln(diagnostics, err)
		} else {
			fmt.Fprintln(diagnostics, "归档事务未完成")
		}
	}
	return ncli.ExitCode(errors.Join(err, ctx.Err()))
}
