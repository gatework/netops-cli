package suite

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	store "github.com/gatework/netops/v2/store/environment"
)

func incidentAbsence(t *testing.T, root, id string, at time.Time) {
	t.Helper()
	m := stationMember(id, "ap1", at)
	m.Locations = nil
	m.Capture.Outputs[0].Raw = "display wlan client verbose\nTotal number of clients: 0\n<AC-1>\n"
	m.Capture.Outputs[1].Raw = "display dot1x connection\nTotal connections: 0\n<AC-1>\n"
	publishIncident(t, root, id, at, m)
}

func TestIncidentPresence(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC)
	req := incidentRequest(at)
	publishStation(t.Context(), t, root, "before", "ap1", at)
	incidentAbsence(t, root, "missing", at.Add(time.Minute))
	after := at.Add(2 * time.Minute)
	publishStation(t.Context(), t, root, "after", "ap1", after)
	d, err := Diagnose(historyContext(t), req)
	if err != nil || d.Window == nil || d.Window.Presence == nil || d.Window.Presence.State != "absent_after_seen" ||
		d.SymptomAssessment.State != "clues" || containsClaim(d.Facts, "wireless.window_session_observed") {
		t.Fatalf("negative round: %v %v %+v", err, d.Gaps, d.Window)
	}
	req.Until = after.Add(time.Minute).Format(time.RFC3339)
	for _, symptom := range []string{"disconnect", "address", "connect"} {
		req.Symptom = symptom
		d, err = Diagnose(historyContext(t), req)
		if err != nil || d.Window.Presence == nil || d.Window.Presence.State != "seen_again" || d.Window.Roams+d.Window.Reassociations != 0 ||
			!slices.Contains(d.Gaps, "wireless.service_recovery_unverified") || !containsClaim(d.Facts, "wireless.window_session_observed") ||
			!containsClaim(d.Facts, "wireless.window_vlan_mismatch") || !containsClaim(d.Facts, "wireless.window_seen_again") ||
			len(d.Steps) != 1 || d.Steps[0].Collection != "after" || !d.Steps[0].ObservedAt.Equal(after) || len(d.Steps[0].Evidence) != 2 {
			t.Fatalf("return %s: %v %v %+v %+v", symptom, err, d.Gaps, d.Window, d.Steps)
		}
		vlanRelevant := symptom != "disconnect"
		if strings.Contains(d.NextSteps[0], "VLAN") != vlanRelevant || containsClaim(d.Hypotheses, "wireless.window_vlan_mismatch") != vlanRelevant ||
			(d.Status == "findings") != vlanRelevant {
			t.Fatalf("misleading advice: %v %v", d.Status, d.NextSteps)
		}
		report, err := json.Marshal(d.document(req))
		if err != nil || strings.Contains(string(report), "hidden-user") || strings.Contains(string(report), "ap1") ||
			strings.Contains(string(report), "Corp") || strings.Contains(string(report), "wireless.collect") {
			t.Fatal("private identifier or collection action in historical report")
		}
	}
}

func TestIncidentAuthorizationClock(t *testing.T) {
	for _, tc := range []struct {
		name        string
		skew        time.Duration
		changed, ok bool
	}{
		{"before_return", -time.Second, false, false},
		{"same_batch", 19 * time.Second, false, true},
		{"at_end", time.Minute, false, false},
		{"different_network", time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := diagnosisRoot(t)
			diagnosisInventory(t, primaryAC)
			at := time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC)
			publishStation(t.Context(), t, root, "before", "ap1", at)
			incidentAbsence(t, root, "gap", at.Add(time.Minute))
			after := at.Add(2 * time.Minute)
			m := stationMember("after", "ap1", after)
			if tc.changed {
				m.Capture.Outputs[0].Raw = strings.Replace(m.Capture.Outputs[0].Raw, "Corp", "Guest", 1)
			}
			m.Capture.Outputs[1].RecordedAt = after.Add(tc.skew)
			m.Capture.Outputs[1].Raw = strings.Replace(m.Capture.Outputs[1].Raw, "120", "100", 1)
			publishIncident(t, root, "after", after, m)
			req := incidentRequest(at)
			req.Until = after.Add(time.Minute).Format(time.RFC3339)
			d, err := Diagnose(historyContext(t), req)
			if err != nil || containsClaim(d.Facts, "wireless.window_vlan_match") != tc.ok ||
				containsClaim(d.Facts, "wireless.window_session_observed") != tc.ok ||
				slices.Contains(d.Gaps, "wireless.window_network_changed") != tc.changed ||
				slices.Contains(d.Gaps, "wireless.window_auth_unverified") != (!tc.changed && !tc.ok) {
				t.Fatalf("auth evidence: %v %v %+v", err, d.Gaps, d.Facts)
			}
		})
	}
}

func TestIncidentFailedAttempts(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC)
	publishStation(t.Context(), t, root, "old", "ap1", at.Add(-time.Minute))
	dev := stationMember("failed", "ap1", at).Device
	publishIncident(t, root, "failed", at, store.Member{Device: dev, Receipt: cache.Receipt{Device: dev, Source: cache.SourceUnavailable, Failure: "timeout", LastAttempt: at}})
	for _, subject := range []string{"192.0.2.10", "02:00:5e:10:00:01", ""} {
		req := incidentRequest(at)
		req.Target = subject
		if subject == "" {
			req.Account = "hidden-user"
		}
		d, err := Diagnose(historyContext(t), req)
		if err != nil || !slices.Contains(d.Gaps, "wireless.window_collection_failed") || d.Window.Samples != 0 || d.Window.Presence != nil ||
			len(d.Evidence) > 0 || len(d.Collections) > 0 || len(d.NextSteps) != 1 || strings.Contains(d.NextSteps[0], "MAC") {
			t.Fatalf("failed acquisition: %v %v %v", err, d.Gaps, d.NextSteps)
		}
	}
}

func TestIncidentConciseOutput(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC)
	req := incidentRequest(at)
	render := func() string {
		t.Helper()
		d, err := Diagnose(historyContext(t), req)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		if err = d.render(&out, req, "netops"); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	dev := stationMember("failed", "ap1", at).Device
	publishIncident(t, root, "failed", at, store.Member{Device: dev, Receipt: cache.Receipt{Device: dev, Source: cache.SourceUnavailable, Failure: "timeout", LastAttempt: at}})
	failed := render()
	if strings.Count(failed, "采集失败回执") != 1 || !strings.Contains(failed, "管理网络") || !strings.Contains(failed, "核查范围") ||
		strings.Contains(failed, "候选原因") || strings.Contains(failed, "wireless.") || strings.Contains(failed, "MAC") {
		t.Fatalf("unexpected failure guidance: %s", failed)
	}
	at = at.Add(time.Hour)
	req = incidentRequest(at)
	publishStation(t.Context(), t, root, "before", "ap1", at)
	incidentAbsence(t, root, "absent", at.Add(30*time.Second))
	publishStation(t.Context(), t, root, "after", "ap1", at.Add(time.Minute))
	back := render()
	if strings.Count(back, "在线认证会话") != 1 || strings.Contains(back, "window_session_observed") ||
		strings.Contains(back, "wireless.") || !strings.Contains(back, "业务已恢复") || !strings.Contains(back, "VLAN 为 120") {
		t.Fatalf("missing or duplicated session evidence: %s", back)
	}
}
