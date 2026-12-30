package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	ncli "github.com/gatework/netops/v2/cli"
)

func TestWirelessDiscoveryHelp(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if code := ncli.Discover(t.Context(), discoveryTree(), []string{"commands", "--json"}, &out, io.Discard); code != 0 {
		t.Fatalf("catalog exit code %d", code)
	}
	var doc struct {
		Result struct {
			Commands []struct {
				Path, Usage, Example, Effect, Configuration string
				Flags                                       []struct{ Name, Description string }
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	topics := map[string]bool{"inspect ap list": true, "patrol": true, "coverage": true, "redundancy": true}
	for _, row := range doc.Result.Commands {
		name, wireless := strings.CutPrefix(row.Path, "netops wireless ")
		if !wireless || !topics[name] {
			continue
		}
		if !strings.HasPrefix(row.Usage, row.Path) || !strings.Contains(row.Example, row.Path) ||
			strings.Contains(row.Example, "\n  wireless ") || row.Effect != "offline_read" || row.Configuration != "environment" {
			t.Errorf("inconsistent topic: %+v", row)
		}
		for _, flag := range row.Flags {
			switch flag.Name {
			case "live", "snapshot", "env-file", "cache-dir":
				t.Errorf("%s offers unsupported --%s", name, flag.Name)
			case "collection-id":
				if name == "inspect ap list" && !strings.Contains(flag.Description, "netops wireless inspect controller list") {
					t.Errorf("incorrect batch hint: %s", flag.Description)
				}
			}
		}
		delete(topics, name)
	}
	if len(topics) > 0 {
		t.Fatalf("missing wireless topics: %v", topics)
	}
}
