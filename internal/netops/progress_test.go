package netops

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/failure"
)

func TestBackupProgressTracksStagesAndRepaints(t *testing.T) {
	var out bytes.Buffer
	start := time.Unix(0, 0)
	p := newBackupProgress(&out, 100, 2, 1, 2, start)
	first, second := testDevice("1"), testDevice("2")
	p.stage(first, backupLogin, start)
	p.stage(second, backupLogin, start)
	p.stage(first, backupCollect, start.Add(time.Second))
	p.paint(start.Add(2 * time.Second))
	for _, want := range []string{"备份配置：1/3（33.3%）", "跳过 1", "登录 1", "配置采集 1", "排队 0", "并发 2", "最长阶段 " + second.Mgmt.String() + " 登录 2 秒"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
	p.finish(batch.Result[config.Archived]{Device: second, State: batch.StateSucceeded})
	p.paint(start.Add(3 * time.Second))
	if !strings.Contains(out.String(), "\x1b[5A") || !strings.Contains(out.String(), "备份配置：2/3（66.7%）") {
		t.Fatalf("panel did not repaint: %q", out.String())
	}
}

func TestBackupSingleLineKeepsSkippedAndUnconfirmed(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	r := Runtime{Err: &out, Environ: map[string]string{"TERM": "dumb"}}
	p := r.backupDisplay(t.Context(), 3, 1, 3, false)
	a, b := testDevice("1"), testDevice("2")
	p.events.Started(a)
	p.events.Started(b)
	p.events.Finished(batch.Result[config.Archived]{Device: a, State: batch.StateSucceeded})
	p.events.Finished(batch.Result[config.Archived]{Device: b, State: batch.StateFailed, Codes: []failure.Code{failure.CodeUnconfirmed}})
	if err := p.close([]batch.Result[config.Archived]{{Device: testDevice("3"), State: batch.StateSkipped}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"备份配置 4/4", "成功 1", "失败 0", "跳过 2", "待核实 1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q: %s", want, out.String())
		}
	}
}

func TestOrdinaryBackupProgressModes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"aggregate", []string{"collect", "--json"}, "备份配置 1/1"},
		{"details", []string{"collect", "--details", "--json"}, "处理中"},
		{"quiet after command", []string{"collect", "--json", "--quiet"}, ""},
		{"quiet before command", []string{"--quiet", "collect", "--json"}, ""},
		{"both before command", []string{"--json", "--quiet", "collect"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, out, diag := testRuntime(t, &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}})
			if exit := r.Run(t.Context(), tc.args); exit != 0 {
				t.Fatalf("exit %d: %s", exit, diag.String())
			}
			var doc struct {
				Schema, Operation string
				Result            runResult
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != "netops.collect" || !doc.Result.Success {
				t.Fatalf("backup schema %q, success %t: %v", doc.Schema, doc.Result.Success, err)
			}
			if tc.want == "" && diag.Len() != 0 || tc.want != "" && !strings.Contains(diag.String(), tc.want) {
				t.Fatalf("expected %q in %q", tc.want, diag.String())
			}
		})
	}
}
