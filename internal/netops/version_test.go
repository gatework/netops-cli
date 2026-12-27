package netops

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

func TestRootVersionUsesParsedFormat(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--json", "--version"}, {"--version", "--json"}, {"--format", "json", "--version"}, {"--version=true", "--format=json"}, {"version", "--json"},
	} {
		r, out, diag := testRuntime(t, &fakeDialer{})
		r.Environ["NETOPS_CONFIG"] = "/missing/config"
		before := slices.Clone(args)
		code := r.Run(t.Context(), args)
		var doc struct {
			Operation string
			Result    struct{ Version string }
		}
		if code != 0 || !slices.Equal(args, before) || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Operation != "netops.version" || doc.Result.Version != ncli.Version() || diag.Len() != 0 {
			t.Fatalf("%v exit %d: %s / %s", args, code, out, diag)
		}
	}
	r, out, diag := testRuntime(t, &fakeDialer{})
	if code := r.Run(t.Context(), []string{"--version"}); code != 0 || out.String() != "netops "+ncli.Version()+"\n" {
		t.Fatalf("text version exit %d: %s / %s", code, out, diag)
	}
}

func TestVersionPreservesFlagValuesAndOperands(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"probe", "--value", "--version", "--json"},
		{"--json", "probe", "--", "--version"},
		{"--json", "--env-file", "--version", "probe"},
	} {
		r, out, diag := testRuntime(t, &fakeDialer{})
		r.Extend = func(root *cobra.Command) {
			cmd := &cobra.Command{Use: "probe", RunE: func(c *cobra.Command, operands []string) error {
				value, _ := c.Flags().GetString("value")
				envFile, _ := c.Flags().GetString("env-file")
				return ncli.WriteCommandResult(c, []string{value, envFile, strings.Join(operands, " ")}, nil)
			}}
			cmd.Flags().String("value", "", "argument")
			root.AddCommand(cmd)
		}
		code := r.Run(t.Context(), args)
		var doc struct {
			Operation string
			Result    []string
		}
		if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Operation != "netops.probe" || !slices.Contains(doc.Result, "--version") {
			t.Fatalf("%v exit %d: %s / %s", args, code, out, diag)
		}
	}
}

func TestMachineFormatOnEarlyExit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		flags []string
		json  bool
	}{
		{[]string{"--json=1"}, true},
		{[]string{"--json=TRUE"}, true},
		{[]string{"--json=0", "--json=t"}, true},
		{[]string{"--json", "--json=false"}, false},
		{[]string{"--json=F"}, false},
		{[]string{"--format=json", "--format", "text"}, false},
		{[]string{"--format", "text", "--format=json"}, true},
		{[]string{"--json=false", "--format=json"}, true},
		{[]string{"--json", "--format=text"}, true},
		{[]string{"--settings", "--json"}, false},
		{[]string{"--", "--json"}, false},
	} {
		for _, prefix := range [][]string{{"collect"}, {"collect", "--bad-flag"}, {"invalid-subcommand"}, {"version", "--unknown"}, {"change", "--verify", "bad"}} {
			for _, cancelled := range []bool{false, true} {
				r, out, diag := testRuntime(t, &fakeDialer{})
				r.Source = nil
				args := slices.Concat(prefix, tc.flags)
				ctx, cancel := context.WithCancel(t.Context())
				if cancelled {
					cancel()
				}
				code := r.Run(ctx, args)
				cancel()
				var doc struct {
					Status string
					Schema string
				}
				valid := json.Unmarshal(out.Bytes(), &doc) == nil && doc.Schema == term.OperationSchema
				if code == 0 || valid != tc.json || cancelled && (code != term.ExitInterrupted || valid && doc.Status != "interrupted") {
					t.Errorf("%v cancel=%t exit=%d: %s / %s", args, cancelled, code, out, diag)
				}
			}
		}
	}
}

func TestReferenceValidationPrecedesChangeHandler(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("1", 32)
	for _, args := range [][]string{
		{"--verify", id, "--select", "site=a"}, {"--verify", id, "--exclude", "site=b"},
		{"--show", id, "--select", "site=a"}, {"--show", id + id, "--exclude", "site=b"},
		{"--verify", id + id}, {"--show", id + "z"},
	} {
		r, out, diag := testRuntime(t, &fakeDialer{})
		r.Extend = func(root *cobra.Command) {
			cmd, _, err := root.Find([]string{"change"})
			if err != nil {
				t.Fatal(err)
			}
			cmd.RunE = func(*cobra.Command, []string) error { t.Fatal("dispatched invalid change"); return nil }
		}
		code := r.Run(t.Context(), append([]string{"change", "--json"}, args...))
		var doc struct{ Operation, Status string }
		if code != term.ExitUsage || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Operation != "netops.change."+args[0][2:] || doc.Status != "invalid" {
			t.Errorf("%v exit=%d %s / %s", args, code, out, diag)
		}
	}
}
