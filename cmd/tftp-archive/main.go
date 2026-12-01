// Command tftp-archive runs the dedicated v3 archive worker.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gatework/netops-cli/internal/archive"
)

func main() {
	// A disconnected reader is an output error, including during a transfer.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(run())
}
func run() int {
	f := flag.NewFlagSet("tftp-archive", flag.ContinueOnError)
	var usage bytes.Buffer
	f.SetOutput(&usage)
	root := f.String("root", "", "专用 TFTP 接收目录（绝对路径）")
	version := f.Bool("version", false, "显示协议版本")
	recoverFile := f.String("recover", "", "停妥全部上传后，人工解除该文件的隔离")
	if e := f.Parse(os.Args[1:]); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			if _, err := usage.WriteTo(os.Stdout); err != nil {
				return 1
			}
			return 0
		}
		_, _ = usage.WriteTo(os.Stderr)
		return 2
	}
	if *version {
		if _, err := fmt.Fprintln(os.Stdout, "tftp-archive protocol", archive.Version); err != nil {
			return 1
		}
		return 0
	}
	if *root == "" {
		f.SetOutput(os.Stderr)
		f.PrintDefaults()
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stop()
	var err error
	if *recoverFile != "" {
		err = archive.Recover(ctx, *root, *recoverFile)
	} else {
		err = archive.Serve(ctx, *root, os.Stdin, os.Stdout)
	}
	if err != nil {
		_, _ = io.WriteString(os.Stderr, "归档事务未完成\n")
		return 1
	}
	return 0
}
