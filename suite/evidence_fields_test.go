package suite

import (
	"bytes"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	baseline "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/operator"
)

// Derive coverage from the provider, so a new operation or optional input
// cannot be missing from the CLI while still appearing in discovery.
func TestEvidenceBaselineAtomicRoutes(t *testing.T) {
	t.Setenv("GATEWORK_HOME", t.TempDir())
	catalog := cliCatalog()
	for _, source := range baseline.AtomicOperations() {
		t.Run(source.ID, func(t *testing.T) {
			if source.ID == "baseline.patrol" || source.ID == "baseline.review" {
				item, err := lookup(catalog, source.ID)
				if err != nil || !slices.Equal(item.Route, strings.Split(source.ID, ".")) || !reflect.DeepEqual(item.InputSchema, source.InputSchema) {
					t.Fatal("native patrol route", err, item.Route)
				}
				return
			}
			if !evidenceRoute(source) {
				t.Fatalf("missing evidence route for %s (%s)", source.ID, source.Effect)
			}
			op, err := lookup(catalog, source.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(op.Route, []string{"netops", "evidence", source.ID}) || op.Effect != source.Effect {
				t.Fatalf("unexpected route %v (%s)", op.Route, op.Effect)
			}
			perm, scope := source.ManagedAccess()
			if p, s := op.ManagedAccess(); p != perm || s != scope {
				t.Fatalf("access changed from %s/%s to %s/%s", perm, scope, p, s)
			}
			if !reflect.DeepEqual(op.InputSchema, source.InputSchema) {
				t.Fatal("CLI changed the provider input contract")
			}
			checkBaselineArguments(t, op)
		})
	}
}

func checkBaselineArguments(t *testing.T, op operator.Operation) {
	t.Helper()
	samples := input{
		"finding_ids": []string{strings.Repeat("a", 64), strings.Repeat("b", 64)},
		"environment": "lab", "device_key": strings.Repeat("a", 64), "collection_id": "sample",
		"snapshot_id": strings.Repeat("b", 64), "report": "audit/report.json",
		"patrol_ref": strings.Repeat("f", 64), "finding_id": strings.Repeat("c", 64), "revision": strings.Repeat("d", 64),
		"limit": 1, "offset": 0, "objects": false, "before": "earlier",
		"dimension": []string{"config", "interfaces"}, "table": "interfaces",
		"topic": "nac", "platform": "h3c", "rule": "nac.ports",
		"before_ref": strings.Repeat("a", 64), "after_ref": strings.Repeat("b", 64),
		"group_ref": strings.Repeat("c", 64), "assessment_ref": strings.Repeat("d", 64),
		"view": "compact", "state": "all", "severity": "high",
		"target": "SW01", "latest": true, "report_ref": strings.Repeat("e", 64), "group_by": "site",
	}
	args := input{}
	for key := range op.InputSchema["properties"].(input) {
		value, ok := samples[key]
		if !ok {
			t.Fatalf("missing CLI sample for %q", key)
		}
		args[key] = value
	}
	if args["patrol_ref"] != nil {
		checkEvidenceRoundTrip(t, op, input{"device_key": args["device_key"], "rule": args["rule"], "collection_id": "sample", "patrol_ref": args["patrol_ref"]})
		delete(args, "patrol_ref")
	}
	if op.ID == "baseline.standard.explain" {
		checkEvidenceRoundTrip(t, op, input{"device_key": args["device_key"], "rule": args["rule"], "report_ref": args["report_ref"]})
		delete(args, "report_ref")
	}
	if args["finding_ids"] != nil {
		checkEvidenceRoundTrip(t, op, input{"report_ref": args["report_ref"], "finding_ids": args["finding_ids"]})
		delete(args, "finding_ids")
		delete(args, "rule")
		delete(args, "severity")
	}
	if args["group_ref"] != nil {
		byGroup := input{"report_ref": args["report_ref"], "group_ref": args["group_ref"]}
		checkEvidenceRoundTrip(t, op, byGroup)
		delete(args, "group_ref")
	}
	// Dynamic assessment contexts must not be added to historical reports.
	assessmentRef := args["assessment_ref"]
	delete(args, "assessment_ref")
	// Exercise the digest variant independently of the legacy path.
	if args["report_ref"] != nil && args["report"] != nil {
		byRef := maps.Clone(args)
		delete(byRef, "report")
		delete(byRef, "collection_id")
		if op.ID != "baseline.compare" && op.ID != "baseline.finding.recheck" {
			delete(byRef, "snapshot_id")
		}
		checkEvidenceRoundTrip(t, op, byRef)
		delete(args, "report_ref")
	}
	// A report is a separate source except when comparing or rechecking.
	if args["report"] != nil && op.ID != "baseline.compare" && op.ID != "baseline.finding.recheck" {
		report := maps.Clone(args)
		delete(report, "collection_id")
		delete(report, "snapshot_id")
		checkEvidenceRoundTrip(t, op, report)
		delete(args, "report")
	}
	if assessmentRef != nil {
		args["assessment_ref"] = assessmentRef
	}
	if args["snapshot_id"] != nil {
		snapshot := maps.Clone(args)
		delete(snapshot, "collection_id")
		checkEvidenceRoundTrip(t, op, snapshot)
		delete(args, "snapshot_id")
	}
	checkEvidenceRoundTrip(t, op, args)
}

func checkEvidenceRoundTrip(t *testing.T, op operator.Operation, args input) {
	t.Helper()
	argv, err := op.CommandLine(args)
	if err != nil {
		t.Fatalf("render %v: %v", args, err)
	}
	if len(argv) < 4 || !slices.Equal(argv[:2], []string{"netops", "evidence"}) {
		t.Fatalf("wrong command %v", argv)
	}
	cmd := evidenceCommand()
	cmd.Flags().String("environment", "", "")
	jsonMode := cmd.Flags().Bool("json", false, "")
	if err := cmd.ParseFlags(argv[2:]); err != nil {
		t.Fatal(err)
	}
	if !*jsonMode || !slices.Equal(cmd.Flags().Args(), []string{op.ID}) {
		t.Fatalf("wrong JSON route %v", argv)
	}
	got, err := evidenceArguments(cmd.Flags())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, args) {
		t.Fatalf("CLI decoded %#v, want %#v", got, args)
	}
}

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
		{"fabric.collection.quality", input{"collection_id": "fixed", "limit": 2}},
		{"fabric.retry.review", input{"collection_id": "new", "previous_collection_id": "old"}},
		{"fabric.region.evaluate", input{"collection_id": "new", "previous_collection_id": "old", "region": "west", "rule_id": "fabric.switch_scale"}},
		{"fabric.refresh.one", input{"collection_id": "new", "subject_id": "alias", "dimension": []string{"vpc", "configuration"}}},
		{"fabric.path.trace", input{"collection_id": "new", "source_id": "src", "target_id": "dst"}},
		{"fabric.risk.recheck", input{"before": "old", "after": "new", "rule_id": "fabric.vpc_unhealthy", "subject_id": "peer"}},
		{complianceID, input{"fabric_collection_id": "f", "baseline_collection_id": "b", "subject_id": "alias", "evaluation_id": "e"}},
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
