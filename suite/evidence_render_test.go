package suite

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRenderWirelessEvidence(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	page := input{
		"scope": input{"environment": "lab"}, "gaps": []string{"not_observed"},
		"rows":  []input{{"name": "AP\n\x1b", "counter": int64(9007199254740993)}},
		"total": 2, "next_offset": 1,
	}
	doc := input{"operation": "wireless.ap.list", "status": "partial", "result": page}
	if err := renderEvidence(cmd, doc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"lab", "not_observed", "9007199254740993", "AP\\u000a\\u001b", "--offset 1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
	out.Reset()
	doc["result"] = nil
	doc["issues"] = []input{{"code": "collection_unavailable"}}
	if err := renderEvidence(cmd, doc); err != nil || !strings.Contains(out.String(), "collection_unavailable") {
		t.Fatalf("missing reason for unavailable page: %v %q", err, out.String())
	}
}
