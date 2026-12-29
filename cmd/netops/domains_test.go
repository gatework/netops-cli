package main

import (
	"slices"
	"testing"
)

func TestDomainRouting(t *testing.T) {
	t.Parallel()
	for _, domain := range domains {
		t.Run(domain.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct{ args, want []string }{
				{[]string{domain.name}, []string{"--help"}},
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
