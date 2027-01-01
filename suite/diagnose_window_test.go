package suite

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestComplaintBeforeIncidentalVLAN(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	publishStation(t.Context(), t, root, "current", "ap1", time.Now().UTC().Add(-time.Minute))
	for _, tc := range []struct{ symptom, want string }{
		{"disconnect", "掉线"}, {"roam", "漫游"}, {"slow", "信号"}, {"connect", "VLAN"}, {"address", "VLAN"},
	} {
		q := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", Symptom: tc.symptom, Select: []string{"site=hq"}}
		d, err := Diagnose(t.Context(), q)
		if err != nil || len(d.NextSteps) == 0 || !strings.Contains(d.NextSteps[0], tc.want) || !containsClaim(d.Facts, "wireless.vlan_conflict") {
			t.Errorf("%s: first suggestion %v, err %v", tc.symptom, d.NextSteps, err)
		}
		if slices.Contains([]string{"disconnect", "roam"}, tc.symptom) {
			actions, _ := d.document(q)["next_actions"].([]input)
			if len(actions) != 0 || containsClaim(d.Hypotheses, "wireless.vlan_conflict") {
				t.Errorf("%s: unrelated preview or cause", tc.symptom)
			}
		}
	}
}

func historyContext(t *testing.T) context.Context {
	t.Helper()
	return operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{StationHistory: true, Account: true})
}

func incidentRequest(at time.Time) DiagnoseRequest {
	return DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", Symptom: "disconnect", Since: at.Format(time.RFC3339), Until: at.Add(2 * time.Minute).Format(time.RFC3339), Select: []string{"site=hq"}}
}

func publishIncident(t *testing.T, root, id string, at time.Time, m store.Member) {
	t.Helper()
	for i, o := range m.Capture.Outputs {
		r := &m.Receipt.Dimensions[i]
		r.ObservedAt = o.RecordedAt
		r.Commands[0].Digest = o.Digest()
		r.Commands[0].ObservedAt = o.RecordedAt
	}
	if err := store.Publish(t.Context(), root, "lab", store.Collection{ID: id, Module: "wireless", Started: at, Finished: at, Devices: []store.Member{m}}); err != nil {
		t.Fatal(err)
	}
}

func TestIncidentIdentityAndBounds(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Date(2025, 1, 1, 8, 0, 0, 0, time.FixedZone("east", 8*3600))
	publishStation(t.Context(), t, root, "first", "ap1", at.UTC())
	moveAt := at.UTC().Add(time.Minute)
	move := stationMember("move", "ap2", moveAt)
	move.Capture.Outputs[0].Raw = strings.Replace(move.Capture.Outputs[0].Raw, "AP ID         : 3", "AP ID         : 4", 1)
	publishIncident(t, root, "move", moveAt, move)
	end := at.UTC().Add(2 * time.Minute)
	m := stationMember("new-owner", "ap3", end)
	for i := range m.Capture.Outputs {
		o := &m.Capture.Outputs[i]
		o.Raw = strings.Replace(o.Raw, "0200-5e10-0001", "0200-5e10-0002", 1)
	}
	m.Locations[1].Subject = "02:00:5e:10:00:02"
	publishIncident(t, root, "new-owner", end, m)
	for _, subject := range []string{"192.0.2.10", "02:00:5e:10:00:01", ""} {
		req := incidentRequest(at)
		req.Target = subject
		if subject == "" {
			req.Account = "hidden-user"
		}
		d, err := Diagnose(historyContext(t), req)
		if err != nil || d.Window == nil || d.Window.Incomplete || d.Window.Rounds != 2 || d.Window.Roams != 1 || d.Window.Associations != 2 || d.SymptomAssessment.State != "clues" || !containsClaim(d.Hypotheses, "wireless.window_transition") || !slices.Contains(d.Gaps, "wireless.disconnect_history_unverified") {
			t.Fatalf("subject %s: gaps %v window %+v, err %v", subject, d.Gaps, d.Window, err)
		}
		raw, err := json.Marshal(d.document(req))
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{"new-owner", "hidden-user", "Corp", "wireless.collect", "wireless.vlan_conflict", "ap1"} {
			if strings.Contains(string(raw), v) {
				t.Errorf("unexpected value %q in result", v)
			}
		}
		if subject == "02:00:5e:10:00:01" {
			continue
		}
		req.Until = end.Add(time.Minute).Format(time.RFC3339)
		d, err = Diagnose(historyContext(t), req)
		if err != nil || !slices.Contains(d.Gaps, "wireless.window_identity_ambiguous") || len(d.Evidence) != 0 || len(d.Collections) != 0 || d.Window.Samples != 0 || d.byAccount && d.Target != "" {
			t.Fatalf("identity reuse %q: %v %v", subject, d.Gaps, err)
		}
	}
}

func TestIncidentWindowGuard(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	valid := incidentRequest(now.Add(-time.Hour))
	if _, err := Diagnose(t.Context(), valid); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("missing history grant: %v", err)
	}
	ctx, cancel := context.WithCancel(historyContext(t))
	cancel()
	if _, err := Diagnose(ctx, valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	end := now.Format(time.RFC3339)
	for _, q := range []DiagnoseRequest{
		{Until: end}, {Since: "0s"}, {Since: "-1m"}, {Since: "25h"}, {Since: "2m", Until: "no-time"}, {Since: end, Until: end},
		{Since: "2025-01-01T12:00:00"}, {Since: "30m", Until: now.Add(time.Hour).Format(time.RFC3339)},
		{Since: "1h", Collections: []string{"wireless=one"}}, {Since: "1h", To: "192.0.2.1"}, {Since: "1h", SourceVRF: "default"},
	} {
		if _, err := q.incidentWindow(now); !errors.Is(err, ncli.ErrUsage) {
			t.Errorf("window accepted: %+v", q)
		}
	}
	valid.Since = "24h"
	w, err := valid.incidentWindow(now)
	if err != nil || w.End.Sub(w.Start) != 24*time.Hour || !w.End.Equal(now.Add(-58*time.Minute)) {
		t.Fatalf("relative %v %v", w, err)
	}
	if err := collectionScope(&valid, true, true); !errors.Is(err, ncli.ErrUsage) {
		t.Fatalf("collection allowed %v", err)
	}
}

func TestIncidentMissingEvidence(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC+secondaryAC)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	req := incidentRequest(at)
	check := func(code string) {
		t.Helper()
		d, err := Diagnose(historyContext(t), req)
		if err != nil || !slices.Contains(d.Gaps, code) || d.Status != "partial" || d.SymptomAssessment.State != "unverified" || len(d.NextSteps) != 1 || len(d.refreshDomains()) != 0 {
			t.Fatalf("want %s: %v %v", code, d.Gaps, err)
		}
	}
	check("wireless.window_empty")
	publishStation(t.Context(), t, root, "later", "ap1", at.Add(time.Hour))
	check("wireless.window_empty")
	publishStation(t.Context(), t, root, "one", "ap1", at)
	check("wireless.window_incomplete")
	req.Target = "02:00:5e:10:00:01"
	check("wireless.window_incomplete")
	d, err := Diagnose(historyContext(t), req)
	if err != nil || d.Window.MissingControllers != 1 || d.Window.Associations != 1 || d.Window.Roams != 0 {
		t.Fatalf("partial MAC: %+v %v", d.Window, err)
	}
	req.Select = []string{"site=other"}
	check("wireless.window_inventory_unavailable")
}

func TestIncidentAccountClock(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	req := incidentRequest(at)
	m := stationMember("account", "ap1", at.Add(time.Minute))
	o := &m.Capture.Outputs[0]
	o.Raw = strings.Replace(o.Raw, " Username      : hidden-user\n", "", 1)
	m.Capture.Outputs[1].RecordedAt = at.Add(2 * time.Minute)
	publishIncident(t, root, "account", at.Add(2*time.Minute), m)
	req.Account, req.Target = "hidden-user", ""
	d, err := Diagnose(historyContext(t), req)
	if err != nil || d.Target != "" || !slices.Contains(d.Gaps, "wireless.window_identity_unverified") {
		t.Fatalf("crossed end: %v %v", d.Gaps, err)
	}
	req.Until = at.Add(3 * time.Minute).Format(time.RFC3339)
	d, err = Diagnose(historyContext(t), req)
	if err != nil || d.Target != "02:00:5e:10:00:01" {
		t.Fatalf("in window: %v %v", d.Gaps, err)
	}
}

func TestIncidentCLI(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	publishStation(t.Context(), t, root, "first", "ap1", time.Now().UTC().Add(-time.Minute))
	args := []string{"diagnose", "192.0.2.10", "--environment", "lab", "--symptom", "disconnect", "--since", "30m"}
	hint := runDutyQuery(t, 3, append(args[:6:6], "--select", "site=hq", "--exclude", "site=remote")...)
	first, _, ok := strings.Cut(hint, "授权 VLAN")
	if !ok || !strings.Contains(first, "下一步") || !strings.Contains(first, "掉线") || strings.Count(hint, "下一步  ") != 1 {
		t.Fatalf("symptom guidance should precede unrelated facts: %s", hint)
	}
	if !strings.Contains(hint, "--since 30m") || strings.Contains(hint, "netops netops") || !strings.Contains(hint, "--exclude") || strings.Contains(hint, "建议补采") {
		t.Fatalf("wrong hint: %s", hint)
	}
	out := runDutyQuery(t, 1, args...)
	if !strings.Contains(out, "时段采样") || !strings.Contains(out, "掉线") || strings.Contains(out, "补采") || strings.Contains(out, "hidden-user") {
		t.Fatalf("unexpected: %s", out)
	}
	out = runDutyQuery(t, 1, append(args, "--json")...)
	if !strings.Contains(out, `"window"`) || !strings.Contains(out, `"symptom_assessment"`) || strings.Contains(out, "wireless.collect") {
		t.Fatal("missing window or unsafe action")
	}
	for _, extra := range [][]string{{"--collect", "--all"}, {"--to", "192.0.2.1"}, {"--collection", "wireless=one"}, {"--since", ""}, {"--until", ""}} {
		runDutyQuery(t, 2, append(args, extra...)...)
	}
}

func TestIncidentNameChangeAndIdentityDrift(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	req := incidentRequest(at)
	publishStation(t.Context(), t, root, "one", "ap1", at)
	m := stationMember("two", "renamed", at.Add(time.Minute))
	m.Locations = nil
	publishIncident(t, root, "two", at.Add(time.Minute), m)
	d, err := Diagnose(historyContext(t), req)
	if err != nil || d.Window == nil || d.Window.Associations != 2 || d.Window.Roams != 0 || len(d.Hypotheses) > 0 {
		t.Fatalf("name drift: %v %v", d.Gaps, err)
	}
	m = stationMember("three", "renamed", at.Add(2*time.Minute))
	for i := range m.Capture.Outputs {
		o := &m.Capture.Outputs[i]
		o.Raw = strings.NewReplacer("hidden-user", "other-login", "192.0.2.10", "192.0.2.11").Replace(o.Raw)
	}
	m.Locations = nil
	publishIncident(t, root, "three", at.Add(2*time.Minute), m)
	req.Until = at.Add(3 * time.Minute).Format(time.RFC3339)
	for _, subject := range []string{"192.0.2.10", ""} {
		req.Target = subject
		if subject == "" {
			req.Account = "hidden-user"
		}
		d, err = Diagnose(historyContext(t), req)
		if err != nil || !slices.Contains(d.Gaps, "wireless.window_identity_unverified") || len(d.Evidence) > 0 || len(d.Window.Events) > 0 {
			t.Fatalf("identity drift: %v %v", d.Gaps, err)
		}
	}
}
