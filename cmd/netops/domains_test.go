package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestDomainRouting(t *testing.T) {
	t.Parallel()
	for _, domain := range domains {
		t.Run(domain.name, func(t *testing.T) {
			t.Parallel()
			bare := []string{"--help"}
			if domain.name == "swtele" {
				bare = nil
			}
			for _, tc := range []struct{ args, want []string }{
				{[]string{domain.name}, bare},
				{[]string{"help", domain.name}, []string{"--help"}},
				{[]string{domain.name, "collect", "--json"}, []string{"collect", "--json"}},
				{[]string{"--environment", "prd", "--json", domain.name, "collect"}, []string{"--environment", "prd", "--json", "collect"}},
				{[]string{"--format", "json", domain.name, "collect"}, []string{"--format", "json", "collect"}},
				{[]string{"--format=json", domain.name, "collect"}, []string{"--format=json", "collect"}},
				{[]string{"--settings", "fabric", domain.name, "collect"}, []string{"--settings", "fabric", "collect"}},
				{[]string{"--no-settings", "--env-file", "swtele", domain.name, "collect"}, []string{"--no-settings", "--env-file", "swtele", "collect"}},
				{[]string{"help", domain.name, "collect"}, []string{"collect", "--help"}},
				{[]string{"--environment=" + domain.name, domain.name, "--help"}, []string{"--environment=" + domain.name, "--help"}},
			} {
				before := slices.Clone(tc.args)
				run, got := route(tc.args)
				if run == nil || !slices.Equal(got, tc.want) || !slices.Equal(before, tc.args) {
					t.Fatalf("route(%q) = %q", before, got)
				}
			}
		})
	}
	for _, args := range [][]string{nil, {"--environment", "swtele", "collect"}, {"--settings", "fabric", "collect"}, {"--", "wireless"}, {"collect", "--select", "firemon"}, {"evidence", "fabric.collections"}, {"evidence", "--help"}, {"--environment"}, {"--format"}, {"--format", "fabric", "collect"}, {"--unknown", "wireless"}, {"evidence", "--", "list"}, {"evidence", "--environment", "verify", "fabric.collections"}} {
		if run, _ := route(args); run != nil {
			t.Errorf("unexpected redirect of %q", args)
		}
	}
	for _, action := range []string{"list", "show", "verify", "rebuild"} {
		args := []string{"evidence", "--environment", "lab", action, "--json"}
		if run, tail := route(args); run == nil || !slices.Equal(args, tail) {
			t.Errorf("lost %q", args)
		}
	}
}

func TestSwitchSuiteHelp(t *testing.T) {
	if action := os.Getenv("GATEWORK_TEST_SWITCH_HELP"); action == "impact" || action == "review" || action == "maintenance" || action == "diag" {
		run, args := route([]string{"help", "swtele", action})
		os.Exit(run(args))
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	type topic struct{ action, flag string }
	topics := []topic{{"impact", "--maintenance"}, {"review", "--before"}, {"diag", "netops swtele diag 192.0.2.10"}}
	if command, _, err := switchCommands().Find([]string{"maintenance"}); err == nil && command.Name() == "maintenance" {
		topics = append(topics, topic{"maintenance", "--each-member"})
	}
	for _, tc := range topics {
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestSwitchSuiteHelp$")
		cmd.Env = []string{"HOME=" + home, "GATEWORK_HOME=" + home, "GATEWORK_TEST_SWITCH_HELP=" + tc.action, "GOMAXPROCS=2"}
		cmd.Dir = home
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "netops swtele "+tc.action) || !strings.Contains(string(output), tc.flag) {
			t.Fatalf("missing suite command example for %s: %v %s", tc.action, err, output)
		}
	}
}

func TestOfflineHandoffRouting(t *testing.T) {
	t.Parallel()
	// Values matching a domain name must remain arguments, even through help
	// discovery and the two levels of native command dispatch.
	for _, args := range [][]string{
		{"issues", "reports", "--limit", "10"},
		{"issues", "handoff", "--before", "fabric", "--after", "swtele", "--state", "pending", "--export", "handoff"},
		{"issues", "gaps", "--from", "wireless", "--include-reference"},
	} {
		flags := []string{"--environment", "lab", "--json"}
		argv := slices.Concat(flags, []string{"baseline"}, args)
		run, got := route(argv)
		if run == nil || !slices.Equal(got, slices.Concat(flags, args)) {
			t.Errorf("routing %q: %q", argv, got)
		}
	}
}

func TestSwitchShortcutsAndBareRoute(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ args, want []string }{
		{[]string{"swtele"}, nil},
		{[]string{"swtele", "--help"}, []string{"--help"}},
		{[]string{"--environment", "lab", "swtele", "edge", "GE1/0/1"}, []string{"--environment", "lab", "edge", "GE1/0/1"}},
		{[]string{"--json", "swtele", "192.0.2.1"}, []string{"--json", "192.0.2.1"}},
		{[]string{"swtele", "--", "edge"}, []string{"--", "edge"}},
		{[]string{"swtele", "maintenance", "edge", "Po1"}, []string{"maintenance", "edge", "Po1"}},
	} {
		run, got := route(tc.args)
		if run == nil || got == nil || !slices.Equal(got, tc.want) {
			t.Errorf("route(%q) = %q", tc.args, got)
		}
	}
}
