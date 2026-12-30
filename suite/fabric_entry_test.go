package suite

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	fabric "github.com/gatework/fabric/operator"
	native "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/operator"
)

func TestFabricEntry(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GATEWORK_HOME", "")
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	key := filepath.Join(t.TempDir(), "private-identity")
	t.Setenv("GATEWORK_IDENTITY_KEY_FILE", key)
	run := func(want int, argv ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		cli := native.Runtime{Extend: Register, Out: &out, Err: &diag}
		code := cli.Run(t.Context(), argv)
		text := out.String() + diag.String()
		if code != want || strings.Contains(text, key) {
			t.Fatalf("%v: exit %d, output %q", argv, code, text)
		}
		if slices.Contains(argv, "--json") && !json.Valid(out.Bytes()) {
			t.Fatalf("non-JSON response %q", text)
		}
		return text
	}
	require := func(text string, terms ...string) {
		t.Helper()
		for _, term := range terms {
			if !strings.Contains(text, term) {
				t.Errorf("missing %q in %q", term, text)
			}
		}
	}
	for task, id := range map[string]string{"维护": "fabric.workflow", "定位": "fabric.workflow", "路径": "fabric.path.trace", "故障": "fabric.diagnose", "布线": "fabric.template.list", "邻居": "fabric.peers.inspect", "网关": "fabric.gateway.inspect"} {
		require(run(0, "describe", "--module", "fabric", "--task", task), id)
	}
	require(run(0, "describe", "--module", "fabric", "--task", "不存在"), "没有匹配", "--task 维护")
	require(run(0, "describe", "--module", "fabric", "--task", "impact"), "fabric.workflow --task impact --help")
	help := run(0, "evidence", "fabric.workflow", "--task", "impact", "--help")
	require(help, "--target leaf-01", "--context-ref", "--access-cursor")
	for _, flag := range []string{"--source", "--vrf", "--vlan", "--vni"} {
		if strings.Contains(help, flag) {
			t.Error("unsupported flag in help", flag, help)
		}
	}
	require(run(2, "evidence", "fabric.workflow"), "--task", "--context-ref")
	require(run(2, "evidence", "fabric.workflow", "--task", "impact", "--vrf", "office"), "不接受", "--vrf")
	require(run(2, "evidence", "fabric.workflow", "--context-ref", "REF", "--task", "status"), "已固定")
	require(run(2, "evidence", "fabric.workflow", "--context-ref", "REF", "--cursor", "C", "--access-cursor", "A"), "只能选一种")
	require(run(1, "evidence", "fabric.workflow", "--context-ref", "REF", "--access-cursor", "A"), "GATEWORK_IDENTITY_KEY_FILE")
	require(run(0, "describe", "--module", "fabric", "--offset", "999"), "当前页为空")
	for _, text := range []string{run(0, "evidence", "fabric.path.trace", "--help"), run(0, "describe", "fabric.path.trace")} {
		require(text, "必填", "--collection-id", "--source-id", "--target-id", "fabric.collections", "fabric.object.resolve")
		if strings.Contains(text, "--radio-id") {
			t.Error("unrelated wireless flags in Fabric help")
		}
	}
	require(run(0, "evidence", "fabric.workflow", "--help"), "impact", "--source", "--target", "--allow-field hostname")
	run(0, "evidence", "fabric.workflow", "--help", "--json")
	require(run(2, "evidence", "fabric.path.trace"), "--collection-id", "--source-id", "--target-id")
	require(run(2, "evidence", "fabric.workflow", "--task", "invalid"), "status", "gateway")
	require(run(2, "evidence", "fabric.workflow", "--task", "locate", "--target", "not-an-address"), "IP", "MAC")
	require(run(2, "evidence", "fabric.workflow", "--task", "locate", "--target", "192.0.2.1", "--target-id", "ref"), "只能选一种")
	require(run(2, "evidence", "fabric.workflow", "--task", "path"), "--source", "--target")
	require(run(2, "evidence", "fabric.workflow", "--task", "locate", "--target-id", "reference"), "--collection-id")
	require(run(2, "evidence", "fabric.workflow", "--task", "impact", "--target", "edge"), "--allow-field hostname")
	require(run(2, "evidence", "fabric.route.lookup", "--collection-id", "test", "--ip", "192.0.2.10", "--vrf", "lab"), "--allow-field ip")
	require(run(1, "evidence", "fabric.route.lookup", "--collection-id", "test", "--ip", "192.0.2.10", "--vrf", "lab", "--allow-field", "ip"), "GATEWORK_IDENTITY_KEY_FILE")
	require(run(1, "evidence", "fabric.workflow", "--task", "status", "--json"), "fabric_identity")
	if err := os.WriteFile(key, bytes.Repeat([]byte{2}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	require(run(1, "evidence", "fabric.workflow", "--task", "impact", "--target", "leaf-1", "--allow-field", "hostname"), "待核", "netops path")
	require(run(1, "evidence", "fabric.workflow", "--task", "status", "--json"), "collection_unavailable")
}

func TestFabricTaskCatalogRespectsProjection(t *testing.T) {
	t.Parallel()
	ops := []operator.Operation{{ID: "fabric.path.trace", Effect: "read"}, {ID: "other.path", Effect: "read"}}
	doc, err := describe(ops, input{"task": "路径"})
	rows := doc["result"].([]catalogRow)
	if err != nil || len(rows) != 1 || rows[0].ID != "fabric.path.trace" {
		t.Fatal(err, rows)
	}
}

func TestFabricWorkflowRoundTrip(t *testing.T) {
	t.Parallel()
	op, err := lookup(followUpOperations(), "fabric.workflow")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []input{
		{"task": "path", "source": "192.0.2.1", "target": "192.0.2.2", "region": "lab", "vrf": "red", "vni": 10102, "vlan": 102},
		{"task": "status", "collection_id": "new", "refresh_cursor": "8.opaque-token"},
		{"context_ref": "REF", "access_cursor": "cursor"},
		{"task": "path", "source_id": "a", "target_id": "b", "collection_id": "new", "previous_collection_id": "old", "limit": 5, "cursor": "c"},
	} {
		checkEvidenceRoundTrip(t, op, args)
	}
}

func TestFabricScopeChoices(t *testing.T) {
	t.Parallel()
	a := locationScope{"west", "blue vrf", 101}
	b := locationScope{"east", "red", 102}
	q := locationQuery{target: "192.0.2.20", domains: map[locationScope]bool{a: true, b: true}, doc: newOutcome("locate")}
	q.doc.limit = 20
	for _, scope := range []locationScope{a, a, b} {
		row := locationFact{module: "fabric", scope: scope, key: "device-id", id: "batch-1"}.row(q.target)
		row["stale"] = false
		q.doc.addRow(row)
	}
	q.doc.gap("scope_ambiguous")
	q.suggestScopes("lab")
	if len(q.doc.next) != 2 {
		t.Fatalf("want two scope choices: %v", q.doc.next)
	}
	for _, action := range q.doc.next {
		args := action["arguments"].(input)
		argv, err := queryOperation("locate", "", locate).CommandLine(args)
		if err != nil || !slices.Equal(argv, action["cli"].([]string)) {
			t.Fatalf("cannot replay scope selection: %v %v", argv, err)
		}
		if args["collection"] != nil || args["environment"] != "lab" || args["target"] != q.target || args["vrf"] == nil || args["vni"] == nil || args["region"] == nil {
			t.Fatal(args)
		}
	}
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.Use = "locate IP或MAC"
	q.doc.environment = "lab"
	if err := q.doc.renderQuery(cmd, input{"target": q.target}, q.doc.document(), "netops"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"区域 west", "VRF blue vrf", "VNI 102", "设备 device-id", "多个转发域", "--vni 101", "--environment lab"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, &out)
		}
	}
	q.doc.next = nil
	q.collection = "pinned"
	q.filter.region = "east"
	q.suggestScopes("lab")
	if len(q.doc.next) != 1 || q.doc.next[0]["arguments"].(input)["collection"] != "pinned" {
		t.Fatal("lost pinned scope", q.doc.next)
	}
}

func TestFabricPathCandidateScopes(t *testing.T) {
	t.Parallel()
	r := pathReport{Fabric: &fabric.CollectionPath{
		SourceCandidates:      fabric.PathCandidates{Attached: []fabric.PathLocation{{Switch: "leaf", Region: "west", VRF: "lab", VLAN: 12, VNI: 10012}}},
		DestinationCandidates: fabric.PathCandidates{Remote: []fabric.PathLocation{{Switch: "remote", Region: "east", VRF: "lab", VNI: 10012}}},
	}}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := r.render(cmd, newOutcome("path").document()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--src-region west", "--src-vrf lab", "--src-vni 10012", "--src-vlan 12", "目的端远端学习", "区域 east"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, &out)
		}
	}
}

func TestMaintenanceCommandsUseOnlyProjectedAddresses(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := evidenceCommand()
	cmd.SetOut(&out)
	if err := cmd.ParseFlags([]string{"--task", "impact"}); err != nil {
		t.Fatal(err)
	}
	doc := input{"operation": "fabric.workflow", "result": input{
		"task": "impact", "summary": "维护影响", "collection_id": "original", "scope": input{"environment": "lab", "region": "east"},
		"access": []input{{"port": "Eth1/1", "ips": []string{"192.0.2.6", "192.0.2.6"}}, {"port": "Eth1/3", "macs": []string{"00:11:22:33:44:55"}}},
	}}
	if err := renderEvidence(cmd, doc); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "--environment lab --collection original --region east") != 2 || strings.Count(out.String(), "netops locate 192.0.2.6") != 1 {
		t.Fatal("lost maintenance scope or repeated addresses", out.String())
	}
	out.Reset()
	resumed := evidenceCommand()
	resumed.SetOut(&out)
	if err := resumed.ParseFlags([]string{"--context-ref", "REF", "--access-cursor", "PAGE"}); err != nil {
		t.Fatal(err)
	}
	if err := renderEvidence(resumed, doc); err != nil || !strings.Contains(out.String(), "netops locate 192.0.2.6") {
		t.Fatal("lost resumed impact", out.String(), err)
	}
}
