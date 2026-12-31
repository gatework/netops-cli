package suite

import (
	"slices"
	"testing"
	"time"

	fabricop "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/device"
)

func learningTiming(now time.Time) diagnosisTiming {
	return diagnosisTiming{asOf: now, configTTL: 48 * time.Hour, runtimeTTL: 30 * time.Minute}
}

func TestLearningScopeAndClock(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 30, 0, 0, time.UTC)
	boundary := now.Add(-30 * time.Minute)
	for _, tc := range []struct {
		name, mode  string
		first, last time.Time
		gap         string
	}{
		{"fast boundary", "current", boundary, now, ""},
		{"stale despite fresh SVI", "current", boundary.Add(-time.Nanosecond), now, "fabric.stale_evidence"},
		{"pinned", "replay", now.Add(-24 * time.Hour), boundary, ""},
		{"exclusive end", "incident", boundary, now, "fabric.outside_window"},
		{"inclusive start", "incident", boundary, boundary, ""},
		{"future", "replay", boundary, now.Add(time.Nanosecond), "fabric.time_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := endpointClock{diagnosisTiming: learningTiming(now), runtime: 2 * time.Hour, mode: tc.mode, from: boundary, until: now}
			s := endpointSample{Runtime: "unknown", Service: "not_verified"}
			s.learning("fixed", fabricop.FirstHopReport{Learning: []fabricop.LearningGroup{{ConfigFirst: tc.first, ConfigLast: tc.last, Region: "dc", First: tc.first, Last: tc.last, Status: "conflict", Partial: true, Local: 2}}}, c)
			s.conclude()
			if tc.gap != "" {
				if len(s.FabricLearning) != 0 || !slices.Contains(s.Gaps, tc.gap) {
					t.Fatalf("gap lost: %+v", s)
				}
				return
			}
			if len(s.FabricLearning) != 1 || s.FabricLearning[0].Collection != "fixed" || s.Next != "clarify_scope" || s.Service != "not_verified" || s.Runtime != "unknown" || !slices.Contains(s.Gaps, "fabric.learning_incomplete") || !slices.Contains(s.Gaps, "no_endpoint_evidence") {
				t.Fatalf("learning overstated or missing: %+v", s)
			}
		})
	}
}

func TestLearningDomainTTL(t *testing.T) {
	now := time.Now()
	c := endpointClock{diagnosisTiming: learningTiming(now), runtime: 2 * time.Hour, mode: "current"}
	g := fabricop.LearningGroup{First: now, Last: now, ConfigFirst: now.Add(-48 * time.Hour), ConfigLast: now, NVEFirst: now.Add(-2 * time.Hour), NVELast: now}
	if issue := c.learningIssue(g); issue != "" {
		t.Fatal(issue)
	}
	g.NVEFirst = g.NVEFirst.Add(-time.Nanosecond)
	if issue := c.learningIssue(g); issue != "stale_evidence" {
		t.Fatal("stale NVE not rejected", issue)
	}
	g.NVEFirst, g.NVELast = time.Time{}, time.Time{}
	if issue := c.learningIssue(g); issue != "" {
		t.Fatal("unrelated NVE", issue)
	}
	g.ConfigFirst = g.ConfigFirst.Add(-time.Nanosecond)
	if issue := c.learningIssue(g); issue != "stale_evidence" {
		t.Fatal("stale configuration not rejected", issue)
	}
}

func TestEndpointRegionIsIndependentOfAccessSite(t *testing.T) {
	var q endpointQuery
	q.SrcScope = FabricScope{Region: "dc1", VLAN: 100}
	q.SourceVRF = "PROD"
	sel, err := device.ParseSelection(nil, []string{"site=excluded"})
	if err != nil {
		t.Fatal(err)
	}
	q.Selector = sel
	for _, module := range []string{"wireless", "baseline", "swtele", "fabric"} {
		req := q.domainRequest(module)
		selected := req.regionalSelector()
		if selected.Match(device.Device{Site: "campus"}) != (module != "fabric") || selected.Match(device.Device{Site: "excluded"}) || !selected.Match(device.Device{Site: "dc1"}) {
			t.Fatalf("scope drift in %s", module)
		}
		if req.SrcScope.VLAN != 100 || req.SourceVRF != "PROD" {
			t.Fatal("lost VLAN or VRF")
		}
	}
	if q.SrcScope.Region != "dc1" || len(q.sites()) != 1 {
		t.Fatal("changed the original path")
	}
}
