package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	ac "github.com/gatework/wireless/operator"
)

func TestEndpointWirelessFindings(t *testing.T) {
	at := time.Date(2026, 1, 10, 9, 30, 0, 0, time.UTC)
	clock := endpointClock{mode: "incident", asOf: at.Add(time.Hour), from: at, until: at.Add(5 * time.Minute)}
	for _, tc := range []struct {
		name  string
		code  diagnose.Code
		level diagnose.Level
		layer diagnose.Layer
		want  string
	}{
		{"excellent", diagnose.CodeQuality, diagnose.LevelOK, diagnose.LayerRadio, ""},
		{"good", diagnose.CodeQuality, diagnose.LevelInfo, diagnose.LayerRadio, ""},
		{"fair", diagnose.CodeQuality, diagnose.LevelWarn, diagnose.LayerRadio, "review_radio"},
		{"poor", diagnose.CodeQuality, diagnose.LevelFail, diagnose.LayerRadio, "review_radio"},
		{"missing IPv4", diagnose.CodeNoIPv4, diagnose.LevelFail, diagnose.LayerAddress, "review_address"},
		{"link local", diagnose.CodeLinkLocal, diagnose.LevelFail, diagnose.LayerAddress, "review_address"},
		{"unknown IPv4", diagnose.CodeIPv4Unknown, diagnose.LevelInfo, diagnose.LayerAddress, ""},
		{"partial", diagnose.CodeEvidencePartial, diagnose.LevelWarn, diagnose.LayerControl, ""},
		{"vlan without receipt", diagnose.CodeVLANMismatch, diagnose.LevelWarn, diagnose.LayerAuth, ""},
		{"controller not confirmed", diagnose.CodeNoIPv4, diagnose.LevelFail, diagnose.LayerAddress, ""},
		{"other station", diagnose.CodeNoIPv4, diagnose.LevelFail, diagnose.LayerAddress, ""},
		{"unverified station", diagnose.CodeNoIPv4, diagnose.LevelFail, diagnose.LayerAddress, ""},
		{"out of scope", diagnose.CodeQuality, diagnose.LevelFail, diagnose.LayerRadio, ""},
		{"radio outside window", diagnose.CodeQuality, diagnose.LevelFail, diagnose.LayerRadio, ""},
		{"radio verified", diagnose.CodeQuality, diagnose.LevelFail, diagnose.LayerRadio, "review_radio"},
		{"stale", diagnose.CodeNoIPv4, diagnose.LevelFail, diagnose.LayerAddress, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timing := clock
			st := wireless.AssociatedStation{MAC: wireless.MAC{2, 0, 0, 0, 0, 1}, VLAN: 100}
			c := wireless.AssociationCandidate{DeviceKey: "controller", AP: "lab-ap", ObservationID: "clients", ObservedAt: at, Stations: []wireless.AssociatedStation{st}}
			report := diagnose.Report{MAC: st.MAC, Findings: []diagnose.Finding{{Code: tc.code, Level: tc.level, Layer: tc.layer, Message: "sensitive"}}}
			q := endpointQuery{}
			switch tc.name {
			case "stale":
				timing.mode, timing.runtimeTTL = "current", 30*time.Minute
			case "out of scope":
				q.SrcScope.VLAN = 200
			case "other station":
				report.MAC[5]++
			case "unverified station":
				c.Stations = nil
			case "radio outside window", "radio verified":
				c.Attachment = wireless.AssociationAttachment{ObservationID: "ap", ObservedAt: at, MAC: wireless.MAC{2, 0, 0, 0, 0, 2}}
				report.Signal.ChannelUsageStatus = "measured"
				if tc.name == "radio outside window" {
					c.Attachment.ObservedAt = at.Add(-time.Second)
				}
			}
			result := ac.StationDiagnosis{
				AssociationVerified: tc.name != "controller not confirmed",
				Associations:        wireless.AssociationReport{CollectionID: "batch", Controllers: []wireless.AssociationController{{DeviceKey: "controller", Status: evidence.StatusComplete, ObservedAt: at}}, Candidates: []wireless.AssociationCandidate{c}},
				Reports:             []diagnose.Report{report},
			}
			d := endpointAccess{wireless: make(map[int]endpointFinding)}
			d.inspectStation(result, map[string]endpointDevice{}, &d.endpointDetails)
			d.inspectAP(result)
			s := endpointSample{Runtime: "unknown", Configuration: "unknown", Service: "not_verified"}
			q.accessFacts(&s, newOutcome("diagnose.endpoint"), telemetry.CollectionLocation{}, d, timing)
			s.checkIdentity()
			s.validateDependencies()
			s.conclude()
			if (s.Runtime == "anomaly") != (tc.want != "") || tc.want != "" && s.Next != tc.want || s.Service != "not_verified" {
				t.Fatalf("wrong verdict: %+v", s)
			}
			if !slices.ContainsFunc(s.Observations, func(f endpointFact) bool { return f.Step.Code == string(tc.code) && f.Severity == tc.level.String() }) {
				t.Fatalf("lost severity: %+v", s)
			}
			if data, err := json.Marshal(s); err != nil || bytes.Contains(data, []byte("sensitive")) {
				t.Fatal("finding text escaped")
			}
		})
	}
}

func TestEndpointFixedGatewaySurvivesUnrelatedGap(t *testing.T) {
	q := endpointQuery{Source: "192.0.2.13", SrcScope: FabricScope{Region: "west", VLAN: 100}}
	for _, gap := range []string{"wireless.controller_forwarding", "wireless.uplink_unverified", "runtime_time_skew", "fabric.ambiguous_network", "gateway_candidates_truncated"} {
		t.Run(gap, func(t *testing.T) {
			s := endpointSample{Runtime: "unknown", Configuration: "unknown", Service: "not_verified", Gaps: []string{gap}, Gateways: []gatewayCandidate{{
				Module: "fabric", DeviceKey: "leaf", Region: "west", VLAN: 100, Basis: "matching_subnet", Configuration: "fail", SVI: "fail", VNIState: "fail",
			}}}
			q.assessGateways(&s)
			s.conclude()
			want := gap != "fabric.ambiguous_network" && gap != "gateway_candidates_truncated"
			if (s.Configuration == "anomaly") != want || (s.Next == "review_configuration") != want || s.Runtime != "unknown" || s.Service != "not_verified" {
				t.Fatalf("wrong layer or scope: %+v", s)
			}
		})
	}
}

func TestEndpointFirstScreenPriority(t *testing.T) {
	at := time.Date(2026, 1, 10, 9, 30, 0, 0, time.UTC)
	s := endpointSample{Runtime: "anomaly", Configuration: "anomaly", Service: "not_verified", Next: "review_address", Gaps: []string{"first", "second", "third", "address_reassigned"}}
	for range 8 {
		s.Observations = append(s.Observations, endpointFact{Usable: true, Step: DiagnosticStep{Kind: "port_state", Basis: "observed", Code: "up"}})
		s.Gateways = append(s.Gateways, gatewayCandidate{Address: "192.0.2.1", Configuration: "ok"})
	}
	s.Observations = append(s.Observations, endpointFact{Usable: true, Step: DiagnosticStep{Module: "wireless", Kind: "address", Basis: "inferred", Code: "no_ipv4", ObservedAt: at}, Severity: "fail"})
	s.Gateways = append(s.Gateways, gatewayCandidate{Address: "192.0.2.254", Configuration: "fail", Reason: "missing_svi"})
	r := endpointReport{Target: "02:00:00:00:00:01", From: at, Until: at.Add(time.Hour), Incident: []endpointSample{{}, {}, s}, Handoffs: []endpointHandoff{{Mode: "incident", Group: 2}}}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := renderEndpoint(&b, r); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"异常 1 组", "第 3 组", "无 IPv4 地址", "DHCP", "192.0.2.254", "不同 MAC", "next_actions", "另有 1 组", "另有 3 条", "另有 6 个", "另有 1 项"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("missing %q in %s", w, b.String())
		}
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("text sorting changed JSON evidence order")
	}
}

func TestEndpointAPComparisonPrivacy(t *testing.T) {
	root := diagnosisRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	at := now.Add(-24 * time.Hour)
	publishStation(t.Context(), t, root, "old", "private-old", at)
	publishStation(t.Context(), t, root, "new", "private-new", now.Add(-time.Minute))
	assistant := context.WithValue(t.Context(), assistantKey{}, true)
	original := input{"target": "192.0.2.10", "environment": "lab", "from": at.Format(time.RFC3339), "until": at.Add(time.Minute).Format(time.RFC3339)}
	for _, tc := range []struct {
		name              string
		source, recipient context.Context
	}{
		{"CLI to MCP", t.Context(), assistant},
		{"MCP to CLI", assistant, t.Context()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := invokeEndpoint(tc.source, original)
			if err != nil {
				t.Fatal(err)
			}
			r := doc["result"].(endpointReport)
			if len(r.Incident) != 1 || len(r.Handoffs) != 2 || r.Handoffs[0].Mode != "incident" {
				t.Fatal("missing incident handoff")
			}
			assertAPComparison(t, doc, r.Incident[0].Comparison, isAssistant(tc.source))
			action := doc["next_actions"].([]input)[r.Handoffs[0].Action]
			recheck, err := invokeEndpoint(tc.recipient, action["arguments"].(input))
			if err != nil {
				t.Fatal(err)
			}
			replayed := recheck["result"].(endpointReport)
			if replayed.Verification == nil || replayed.Verification.Status != "matched" || replayed.Replay == nil {
				t.Fatalf("AP projection changed proof: %+v", replayed.Verification)
			}
			assertAPComparison(t, recheck, replayed.Replay.Comparison, isAssistant(tc.recipient))
		})
	}
}

func assertAPComparison(t *testing.T, doc input, c *endpointComparison, assistant bool) {
	t.Helper()
	if c == nil || c.Status != "changed" || len(c.Changes) != 1 || c.Changes[0].Field != "ap" || c.Changes[0].Before.Collection != "old" || c.Changes[0].After.Collection != "new" {
		t.Fatalf("missing AP change: %+v", c)
	}
	change := c.Changes[0]
	first, last := "private-old", "private-new"
	if assistant {
		first, last = ac.APKey(change.Before.DeviceKey, first), ac.APKey(change.After.DeviceKey, last)
		data, err := json.Marshal(doc)
		if err != nil || bytes.Contains(data, []byte("private-")) {
			t.Fatal("assistant output leaked AP names")
		}
	}
	if change.Before.Value != first || change.After.Value != last {
		t.Fatalf("unexpected AP projection: %+v", change)
	}
}
