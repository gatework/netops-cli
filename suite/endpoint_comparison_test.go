package suite

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEndpointCompareCurrent(t *testing.T) {
	at := time.Date(2026, 1, 10, 9, 30, 0, 0, time.UTC)
	port := func(id string, when time.Time) endpointFact {
		return endpointFact{Usable: true, First: when, Last: when, Step: DiagnosticStep{
			Module: "swtele", Kind: "access", Interface: "Ethernet1/1", VLAN: 100, DeviceKey: "sw", MAC: "02:00:00:00:00:01", Basis: "observed",
			Collection: id, ObservationID: id + "-fdb", ObservedAt: when,
		}}
	}
	wifi := func(f endpointFact, ap string) endpointFact {
		f.Step.Module, f.Step.Kind, f.Step.DeviceKey, f.Step.AP, f.Step.Interface = "wireless", "association", "ac", ap, ""
		f.Step.Collection += "-wireless"
		f.Step.ObservationID += "-station"
		return f
	}
	for _, tc := range []struct {
		name, status, reason string
		fields               []string
	}{
		{"canonical port", "unchanged", "", nil},
		{"moved", "changed", "", []string{"port", "vlan"}},
		{"new device", "changed", "", []string{"port"}},
		{"wireless", "changed", "", []string{"ap", "vlan"}},
		{"vlan only", "changed", "attachment_incomplete", []string{"vlan"}},
		{"other controller", "incomparable", "attachment_incomplete", nil},
		{"other VRF", "incomparable", "attachment_incomplete", nil},
		{"missing vlan", "incomparable", "attachment_incomplete", nil},
		{"missing association", "incomparable", "attachment_incomplete", nil},
		{"partial change", "changed", "attachment_incomplete", []string{"port"}},
		{"same time", "incomparable", "no_later_observation", nil},
		{"same collection", "incomparable", "no_later_observation", nil},
		{"overlapping clocks", "incomparable", "no_later_observation", nil},
		{"older current", "incomparable", "no_later_observation", nil},
		{"stale", "incomparable", "attachment_unverified", nil},
		{"inferred", "incomparable", "attachment_unverified", nil},
		{"missing receipt", "incomparable", "attachment_unverified", nil},
		{"conflicting identity", "incomparable", "attachment_ambiguous", nil},
		{"ambiguous window", "incomparable", "attachment_ambiguous", nil},
		{"address reused", "incomparable", "address_reassigned", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := port("old", at), port("new", at.Add(10*time.Minute))
			old := endpointSample{External: &endpointPort{Device: "sw", Port: "Ethernet1/1"}, Service: "not_verified"}
			now := endpointSample{Service: "not_verified"}
			switch tc.name {
			case "canonical port":
				after.Step.Interface = "Eth1/1"
				after.Step.MAC = "0200-0000-0001"
			case "moved":
				after.Step.Interface, after.Step.VLAN = "Eth1/2", 200
			case "new device":
				after.Step.DeviceKey = "other"
			case "wireless", "other controller", "vlan only":
				before, after = wifi(before, "AP1"), wifi(after, "AP2")
				after.Step.VLAN = 200
				if tc.name == "vlan only" {
					after.Step.AP = ""
				}
				if tc.name == "other controller" {
					after.Step.DeviceKey = "other"
				}
			case "other VRF":
				after.Step.VRF = "tenant2"
			case "missing vlan":
				after.Step.VLAN = 0
			case "missing association", "partial change":
				old.Observations = append(old.Observations, wifi(before, "AP1"))
				if tc.name == "partial change" {
					after.Step.Interface = "Eth1/2"
				}
			case "same time":
				after = port("new", at)
			case "same collection":
				after.Step.Collection = before.Step.Collection
			case "overlapping clocks":
				after.First = before.Last
			case "older current":
				after = port("new", at.Add(-time.Minute))
			case "stale":
				after.Usable = false
			case "inferred":
				after.Step.Basis = "inferred"
			case "missing receipt":
				after.Step.ObservationID = ""
			case "conflicting identity":
				now.Gaps = []string{"wireless.endpoint_identity_conflict"}
			case "ambiguous window":
				old.Gaps = []string{"swtele.ambiguous_window_match"}
			case "address reused":
				after.Step.MAC = "02:00:00:00:00:02"
			}
			old.Observations = append(old.Observations, before)
			now.Observations = append(now.Observations, after)
			old.compareCurrent(&now, newOutcome("diagnose.endpoint"))
			c := old.Comparison
			if c == nil || c.Status != tc.status || c.Reason != tc.reason || len(c.Changes) != len(tc.fields) || old.Service != "not_verified" || now.Service != "not_verified" {
				t.Fatalf("unexpected comparison: %+v", c)
			}
			for i, field := range tc.fields {
				change := c.Changes[i]
				if change.Field != field || change.Before.ObservationID != before.Step.ObservationID || change.After.Collection != after.Step.Collection ||
					!change.Before.ObservedAt.Equal(before.Step.ObservedAt) || !change.After.ObservedAt.Equal(after.Step.ObservedAt) {
					t.Fatalf("untraceable change: %+v", change)
				}
			}
			if tc.reason == "address_reassigned" && (old.External != nil || old.Next != "clarify_scope" || !slices.Contains(old.Gaps, tc.reason)) {
				t.Fatalf("unsafe continuation: %+v", old)
			}
		})
	}
}

func TestEndpointRecheckLabels(t *testing.T) {
	at := time.Date(2026, 1, 10, 9, 30, 0, 0, time.UTC)
	for _, tc := range []struct{ status, text string }{
		{"matched", "与原记录一致"}, {"changed", "证据或结论已变化"}, {"unavailable", "无法复验"}, {"rules_changed", "判定规则已变化"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			r := endpointReport{Verification: &endpointVerification{Mode: "incident", AsOf: at, Status: tc.status}, Replay: &endpointSample{External: &endpointPort{Device: "leaf", Port: "Eth1"}}}
			var out bytes.Buffer
			if err := renderEndpoint(&out, r); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"复验", tc.text, at.Format(time.RFC3339), "不能代表当前状态", "业务未验证"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in %q", want, out.String())
				}
			}
			if strings.Contains(out.String(), "net-mcp") {
				t.Fatal("replay offered live lookup")
			}
		})
	}
}
