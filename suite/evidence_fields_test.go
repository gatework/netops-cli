package suite

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestEvidenceObjectSelection(t *testing.T) {
	t.Parallel()
	const rule = "nac.ports"
	key, snapshot := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, tc := range []struct {
		flag string
		want any
	}{{}, {"--objects", true}, {"--objects=false", false}} {
		cmd := evidenceCommand()
		cmd.Flags().String("environment", "", "")
		args := []string{"--environment", "lab", "--device-key", key, "--snapshot-id", snapshot, "--rule", rule}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		got, err := evidenceArguments(cmd.Flags())
		if err != nil || got["objects"] != tc.want || got["rule"] != rule || got["device_key"] != key || got["snapshot_id"] != snapshot {
			t.Errorf("%s: %v %v", tc.flag, got, err)
		}
	}
}

func TestEvidenceAssistantScopes(t *testing.T) {
	t.Setenv("GATEWORK_HOME", t.TempDir())
	for _, tc := range []struct {
		name          string
		only, collect bool
	}{
		{"combined read", false, false},
		{"combined collect", false, true},
		{"baseline read", true, false},
		{"baseline collect", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, closeSession := AssistantSession(tc.only, operator.Grants{"collect": tc.collect})
			defer closeSession()
			seen := map[string]bool{}
			for _, op := range ops {
				if seen[op.ID] {
					t.Fatalf("duplicate operation %s", op.ID)
				}
				seen[op.ID] = true
				if tc.only && !strings.HasPrefix(op.ID, "baseline.") {
					t.Fatalf("foreign operation %s", op.ID)
				}
				if !tc.only && slices.Contains([]string{"fabric.diagnose", "baseline.diagnose", "wireless.risk.list"}, op.ID) {
					if op.Effect != "read" || !slices.Equal(op.Route, []string{"netops", "evidence", op.ID}) {
						t.Fatalf("wrong evidence binding %s %s %v", op.ID, op.Effect, op.Route)
					}
				}
			}
			if !seen["baseline.diagnose"] || seen["fabric.diagnose"] == tc.only || seen["wireless.risk.list"] == tc.only {
				t.Fatal("wrong diagnostic scope")
			}
			if seen["baseline.refresh.one"] != tc.collect || seen["baseline.refresh"] || seen["baseline.change.apply"] {
				t.Fatal("wrong baseline collection or execution scope")
			}
		})
	}
}

func TestEvidenceCommandRoundTrip(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id     string
		fields input
	}{
		{"swtele.refresh", input{"environment": "lab", "select": []string{"id=a", "id=b"}, "exclude": []string{"site=lab"}, "dimension": []string{"cpu", "memory"}}},
		{"swtele.current", input{"environment": "lab", "device_key": "leaf", "dimension": []string{"cpu", "memory"}, "revision": strings.Repeat("f", 64), "offset": 2}},
	} {
		op, err := lookup(followUpOperations(), tc.id)
		if err != nil {
			t.Fatal(err)
		}
		a, err := operator.NextAction(op, tc.fields)
		if err != nil {
			t.Fatal(tc.id, err)
		}
		argv := a["cli"].([]string)
		cmd := evidenceCommand()
		cmd.Flags().String("environment", "", "")
		cmd.Flags().Bool("json", false, "")
		if err := cmd.ParseFlags(argv[2:]); err != nil {
			t.Fatal(argv, err)
		}
		fields, err := evidenceArguments(cmd.Flags())
		if err != nil || !reflect.DeepEqual(fields, tc.fields) || !slices.Equal(cmd.Flags().Args(), []string{tc.id}) {
			t.Fatal(argv, fields, err)
		}
	}
}

func TestEvidenceContinuationHint(t *testing.T) {
	t.Parallel()
	c := evidenceCommand()
	var out bytes.Buffer
	c.SetOut(&out)
	rev := strings.Repeat("a", 64)
	if err := renderEvidence(c, input{"operation": "swtele.current", "result": input{"next_offset": 2, "revision": rev}}); err != nil || !strings.Contains(out.String(), "--offset 2 --revision "+rev) {
		t.Fatal(out.String(), err)
	}
}
