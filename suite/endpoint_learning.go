package suite

import (
	"time"

	fabricop "github.com/gatework/fabric/operator"
)

// Learning is a lead on an authorized, pinned broadcast domain. Neither a
// remote route nor a local MAC proves where the client is physically connected.
type fabricLearning struct {
	Collection  string    `json:"collection_id"`
	Region      string    `json:"region"`
	VRF         string    `json:"vrf,omitempty"`
	VLAN        int       `json:"vlan,omitempty"`
	VNI         int       `json:"vni,omitempty"`
	Status      string    `json:"status"`
	Local       int       `json:"local"`
	Remote      int       `json:"remote"`
	Peer        int       `json:"peer_learned"`
	First       time.Time `json:"observed_from"`
	Last        time.Time `json:"observed_until"`
	ConfigFirst time.Time `json:"config_from"`
	ConfigLast  time.Time `json:"config_until"`
	NVEFirst    time.Time `json:"nve_from,omitzero"`
	NVELast     time.Time `json:"nve_until,omitzero"`
	Partial     bool      `json:"partial,omitempty"`
}

func (s *endpointSample) learning(batch string, report fabricop.FirstHopReport, c endpointClock) {
	if report.MoreLearning {
		s.gap("fabric.learning_truncated")
	}
	for _, g := range report.Learning {
		// Endpoint learning uses the fast location clock, separately from SVI state.
		if issue := c.learningIssue(g); issue != "" {
			s.gap("fabric." + issue)
			continue
		}
		if g.Partial {
			s.gap("fabric.learning_incomplete")
		}
		s.FabricLearning = append(s.FabricLearning, fabricLearning{
			ConfigFirst: g.ConfigFirst, ConfigLast: g.ConfigLast, NVEFirst: g.NVEFirst, NVELast: g.NVELast,
			Collection: batch, Region: g.Region, VRF: g.VRF, VLAN: g.VLAN, VNI: g.VNI, Status: g.Status,
			Local: g.Local, Remote: g.Remote, Peer: g.Peer, First: g.First, Last: g.Last, Partial: g.Partial,
		})
	}
}

func (c endpointClock) learningIssue(g fabricop.LearningGroup) string {
	if issue := c.issue("endpoint", g.First, g.Last); issue != "" {
		return issue
	}
	if issue := c.issue("baseline", g.ConfigFirst, g.ConfigLast); issue != "" {
		return issue
	}
	if !g.NVEFirst.IsZero() || !g.NVELast.IsZero() {
		return c.issue("fabric", g.NVEFirst, g.NVELast)
	}
	return ""
}
