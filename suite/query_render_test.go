package suite

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops-cli/internal/netops"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

func runDutyQuery(t *testing.T, exit int, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	app := netops.Runtime{Extend: Register, Out: &out, Err: &diag}
	if got := app.Run(term.WithRequest(t.Context()), args); got != exit {
		t.Fatalf("%q returned %d, want %d: %s %s", args, got, exit, &diag, &out)
	}
	return out.String()
}

func TestDutyRootHelp(t *testing.T) {
	help := runDutyQuery(t, 0, "--help")
	for _, command := range []string{"netops patrol", "netops wireless patrol", "netops locate 192.0.2.10", "netops diagnose 192.0.2.10", "netops check"} {
		if !strings.Contains(help, command) {
			t.Fatalf("missing %s in %s", command, help)
		}
	}
	checks, _, _ := strings.Cut(help, "采集与任务")
	if !strings.Contains(checks, "\n  patrol ") {
		t.Fatal(help)
	}
}

func TestLocationFollowUp(t *testing.T) {
	root := diagnosisRoot(t)
	publishStation(t.Context(), t, root, "w1", "AP-Old", time.Now().UTC().Add(-48*time.Hour))
	stale := runDutyQuery(t, 1, "locate", "192.0.2.10", "--environment", "lab")
	if !strings.Contains(stale, "不能代表当前状态") || !strings.Contains(stale, "需授权补采") {
		t.Fatal(stale)
	}
	pinned := runDutyQuery(t, 0, "locate", "192.0.2.10", "--environment", "lab", "--collection", "w1")
	_, hint, ok := strings.Cut(pinned, "复核同批无线接入  netops ")
	if !ok || !strings.Contains(pinned, "历史回放") || strings.Contains(pinned, "--collect ") {
		t.Fatal(pinned)
	}
	command, _, _ := strings.Cut(hint, "\n")
	if command != "diagnose 192.0.2.10 --environment lab --collection wireless=w1" {
		t.Fatal(command)
	}
	publishStation(t.Context(), t, root, "w2", "AP-New", time.Now().UTC())
	out := runDutyQuery(t, 3, strings.Fields(command)...)
	first, _, _ := strings.Cut(out, "授权 VLAN")
	if !strings.Contains(first, "无线关联") || !strings.Contains(out, "AP-Old") || strings.Contains(out, "AP-New") || !strings.Contains(out, "上联待核实") {
		t.Fatal(out)
	}
	raw := runDutyQuery(t, 0, "locate", "192.0.2.10", "--environment", "lab", "--json")
	if !json.Valid([]byte(raw)) || strings.Contains(raw, "复核同批") {
		t.Fatal(raw)
	}
}

func TestLocationChoicesAndPaging(t *testing.T) {
	f := newLocationFixture(t)
	f.publish(t, "batch", f.member(t, "batch", "192.0.2.1", "east", "blue", 10100), f.member(t, "batch", "192.0.2.2", "east", "red", 10100))
	out := runDutyQuery(t, 1, "locate", locateIP, "--region", "east", "--vni", "10100", "--collection", "batch", "--limit", "1")
	if !strings.Contains(out, "多个转发范围") || strings.Contains(out, "netops diagnose") {
		t.Fatal(out)
	}
	for _, title := range []string{"限定范围", "下一页"} {
		_, hint, ok := strings.Cut(out, title+"  netops ")
		cmd, _, _ := strings.Cut(hint, "\n")
		if !ok || !strings.Contains(cmd, "--collection batch") || !strings.Contains(cmd, "--environment lab") || !strings.Contains(cmd, "--region east") || !strings.Contains(cmd, "--vni 10100") {
			t.Fatal(out)
		}
		if title == "限定范围" {
			if !strings.Contains(cmd, "--vrf ") {
				t.Fatal(out)
			}
			runDutyQuery(t, 0, strings.Fields(cmd)...)
		} else {
			if !strings.Contains(cmd, "--limit 1 --offset 1") {
				t.Fatal(out)
			}
			runDutyQuery(t, 1, strings.Fields(cmd)...)
		}
	}
	blank := runDutyQuery(t, 1, "locate", locateIP, "--region", "east", "--offset", "10")
	if !strings.Contains(blank, "本页无记录") || strings.Contains(blank, "没有匹配") {
		t.Fatal(blank)
	}
	missing := runDutyQuery(t, 1, "locate", "192.0.2.83", "--region", "east", "--collection", "batch")
	if !strings.Contains(missing, "不能据此判定离线") || !strings.Contains(missing, "--region east") || strings.Contains(missing, "netops diagnose") {
		t.Fatal(missing)
	}
}

func TestScopedDiagnosisAndCheck(t *testing.T) {
	root := diagnosisRoot(t)
	publishStation(t.Context(), t, root, "w1", "AP-Old", time.Now().UTC())
	base := []string{"--environment", "lab", "--select", "site=hq", "--exclude", "site=remote"}
	pinned := runDutyQuery(t, 3, append([]string{"diagnose", "192.0.2.10", "--collection", "wireless=w1"}, base...)...)
	if !strings.Contains(pinned, "netops wireless inspect client diagnose --target 192.0.2.10 --environment lab --collection-id w1 --select site=hq --exclude site=remote") || strings.Contains(pinned, "--collect ") {
		t.Fatal(pinned)
	}
	empty := runDutyQuery(t, 1, append([]string{"check", "--collection", "never"}, base...)...)
	if !strings.Contains(empty, "没有可用评估") || strings.Contains(empty, "补采") {
		t.Fatal(empty)
	}
}

func TestWirelessChoicesPreserveSelectors(t *testing.T) {
	t.Parallel()
	req := DiagnoseRequest{Target: "192.0.2.10", Select: []string{"site=HQ West", "site=East"}, Exclude: []string{"role=lab"}}
	d := Diagnosis{Target: req.Target, Environment: "lab", Status: "partial", Collections: []store.Run{{Module: "wireless", ID: "w1"}}, Gaps: []string{"wireless.multiple_associations", "wireless.uplink_unverified"}}
	for _, device := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		d.Steps = append(d.Steps, DiagnosticStep{Module: "wireless", Collection: "w1", AP: "AP-HQ", DeviceKey: device, Kind: "association", Code: "station", Basis: "inferred"})
	}
	var out strings.Builder
	if err := d.render(&out, req, "./suite test/netops"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "'./suite test/netops' wireless inspect client diagnose") || strings.Count(out.String(), "--collection-id w1 --select 'site=HQ West' --select site=East --exclude role=lab --device-key ") != 2 || !strings.Contains(out.String(), "暂不指定唯一接入点") || !strings.Contains(out.String(), "上联待核实") {
		t.Fatal(out.String())
	}
	req.Exclude = []string{"site=bad\nstate"}
	out.Reset()
	if err := d.render(&out, req, "./suite test/netops"); err != nil || strings.Contains(out.String(), "netops wireless") {
		t.Fatal(err, out.String())
	}
}

func TestScopedLocationChoiceIsReadOnlyAndReplaysVLAN(t *testing.T) {
	f := newLocationFixture(t)
	m := f.switchMember(t, "batch")
	other := slices.Clone(m.Locations)
	other[0].VLAN, other[1].VLAN = 200, 200
	m.Locations = append(m.Locations, other...)
	f.publishSwitch(t, "batch", m)

	out := runDutyQuery(t, 1, "locate", locateIP, "--site", "west", "--collection", "batch", "--limit", "1")
	if !strings.Contains(out, "限定范围") || strings.Contains(out, "需授权补采") || strings.Contains(out, "netops diagnose") {
		t.Fatal(out)
	}
	for _, prefix := range []string{"限定范围", "下一页"} {
		_, line, ok := strings.Cut(out, prefix+"  netops ")
		cmd, _, _ := strings.Cut(line, "\n")
		for _, arg := range []string{"--site west", "--vlan 100", "--collection batch", "--environment lab", "--limit 1"} {
			if !ok || !strings.Contains(cmd, arg) {
				t.Fatal(out)
			}
		}
		out = runDutyQuery(t, 0, strings.Fields(cmd)...)
		if !strings.Contains(out, "VLAN 100") || strings.Contains(out, "VLAN 200") || strings.Contains(out, "netops diagnose") {
			t.Fatal(out)
		}
	}
	if !strings.Contains(out, "MAC 学习口") {
		t.Fatal(out)
	}
}
