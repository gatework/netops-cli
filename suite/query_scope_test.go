package suite

import (
	"errors"
	"testing"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
)

func TestExplicitEmptyScopeDoesNotSelectCurrent(t *testing.T) {
	t.Parallel()
	const target = "192.0.2.71"
	for _, key := range []string{"collection", "select", "exclude"} {
		for _, value := range []any{nil, []any{}, []string{}, []any{""}, []string{"  "}, []string{"swtele=valid", ""}} {
			_, e1 := parseEndpoint(input{"target": target, key: value}, time.Now())
			_, e2 := parsePath(input{"source": target, "destination": "192.0.2.2", key: value})
			_, e3 := invokeDiagnosis(t.Context(), input{"target": target, key: value})
			for route, err := range map[string]error{"endpoint": e1, "path": e2, "diagnose": e3} {
				if !errors.Is(err, ncli.ErrUsage) {
					t.Errorf("%s accepted %s=%#v: %v", route, key, value, err)
				}
			}
		}
	}
	if q, err := parseEndpoint(input{"target": target}, time.Now()); err != nil || len(q.Pins) > 0 {
		t.Fatalf("omitted: %+v, %v", q, err)
	}
	if q, err := parseEndpoint(input{"target": target, "collection": []any{"swtele=old"}}, time.Now()); err != nil || q.Pins["swtele"] != "old" {
		t.Fatalf("pinned: %+v, %v", q, err)
	}
}

func TestEmptyQueryFlags(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"collection", "select", "exclude", "src-vrf", "src-region", "src-vlan", "dst-vni"} {
		cmd := pathCommand()
		if err := validateQueryFlags(cmd); err != nil {
			t.Fatal(err)
		}
		value := ""
		if key == "src-vlan" || key == "dst-vni" {
			value = "0"
		}
		if err := cmd.Flags().Set(key, value); err != nil {
			t.Fatal(err)
		}
		if err := validateQueryFlags(cmd); !errors.Is(err, ncli.ErrUsage) {
			t.Fatalf("%s accepted: %v", key, err)
		}
	}
}
