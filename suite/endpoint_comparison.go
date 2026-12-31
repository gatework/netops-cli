package suite

import (
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
)

// Comparison concerns only observed attachment attributes. Neither a matching
// attachment nor a move proves that the incident or the service recovered.
type endpointComparison struct {
	Status  string           `json:"status"`
	Reason  string           `json:"reason,omitempty"`
	Changes []endpointChange `json:"changes,omitempty"`
}

type endpointChange struct {
	Field  string        `json:"field"`
	Before endpointValue `json:"before"`
	After  endpointValue `json:"after"`
}

type endpointValue struct {
	Value         string    `json:"value"`
	Module        string    `json:"module"`
	Collection    string    `json:"collection_id"`
	DeviceKey     string    `json:"device_key"`
	ObservationID string    `json:"observation_id"`
	ObservedAt    time.Time `json:"observed_at"`
}

type endpointAttachment struct {
	mac           swtele.MAC
	port, station DiagnosticStep
	first, last   time.Time
}

func (s *endpointSample) attachment() (endpointAttachment, string) {
	var a endpointAttachment
	if s == nil {
		return a, "attachment_unverified"
	}
	for _, gap := range s.Gaps {
		switch {
		case strings.HasSuffix(gap, "endpoint_identity_conflict"), strings.HasSuffix(gap, "vlan_scope_conflict"),
			strings.HasSuffix(gap, "ambiguous_window_match"), gap == "wireless.multiple_associations",
			gap == "observations_truncated", gap == "wireless.ap_identity_conflict", gap == "runtime_time_skew":
			return a, "attachment_ambiguous"
		}
	}
	for _, f := range s.Observations {
		st := f.Step
		if !f.Usable || st.Basis != "observed" {
			continue
		}
		var reason string
		switch {
		case st.Module == "swtele" && st.Kind == "access":
			reason = a.record(&a.port, f)
		case st.Module == "wireless" && st.Kind == "association":
			reason = a.record(&a.station, f)
		}
		if reason != "" {
			return a, reason
		}
	}
	if a.mac.IsZero() {
		return a, "attachment_unverified"
	}
	if a.port.VLAN > 0 && a.station.VLAN > 0 && a.port.VLAN != a.station.VLAN {
		return a, "attachment_ambiguous"
	}
	return a, ""
}

func (a *endpointAttachment) record(slot *DiagnosticStep, f endpointFact) string {
	st := f.Step
	mac, err := swtele.ParseMAC(st.MAC)
	if err != nil || mac.IsZero() || mac.Multicast() || st.DeviceKey == "" || st.Collection == "" || st.ObservationID == "" ||
		f.First.IsZero() || st.ObservedAt.Before(f.First) || st.ObservedAt.After(f.Last) {
		return "attachment_unverified"
	}
	if slot.Kind != "" || !a.mac.IsZero() && a.mac != mac {
		return "attachment_ambiguous"
	}
	*slot, a.mac = st, mac
	if a.first.IsZero() || a.first.After(f.First) {
		a.first = f.First
	}
	if a.last.Before(f.Last) {
		a.last = f.Last
	}
	return ""
}

func (s *endpointSample) compareCurrent(current *endpointSample, t *taskResult) {
	c := &endpointComparison{Status: "incomparable"}
	s.Comparison = c
	old, reason := s.attachment()
	if reason != "" {
		c.Reason = reason
		return
	}
	now, reason := current.attachment()
	if reason != "" {
		c.Reason = reason
		return
	}
	if !old.last.Before(now.first) || old.port.Collection != "" && old.port.Collection == now.port.Collection ||
		old.station.Collection != "" && old.station.Collection == now.station.Collection {
		c.Reason = "no_later_observation"
		return
	}
	if old.mac != now.mac {
		c.Reason = "address_reassigned"
		s.gap(c.Reason)
		s.Next = "clarify_scope"
		s.External = nil
		t.gap(c.Reason)
		return
	}
	c.compareAttachments(old, now)
}

func (c *endpointComparison) compareAttachments(old, now endpointAttachment) {
	// A controller-scoped AP label is not a global hardware identifier.
	// Compare station labels only within one controller and VLANs only
	// between observations of the same kind.
	var before, after DiagnosticStep
	if old.port.Kind != "" || now.port.Kind != "" {
		a, b := old.port, now.port
		if a.Interface == "" || b.Interface == "" || a.VRF != b.VRF {
			c.Reason = "attachment_incomplete"
		} else {
			before, after = a, b
			if a.DeviceKey != b.DeviceKey || swtele.InterfaceKey(a.Interface) != swtele.InterfaceKey(b.Interface) {
				c.add("port", a, b, a.Interface, b.Interface)
			}
		}
	}
	if old.station.Kind != "" || now.station.Kind != "" {
		a, b := old.station, now.station
		if a.DeviceKey == b.DeviceKey && a.VLAN > 0 && b.VLAN > 0 {
			before, after = a, b
		}
		if a.AP == "" || b.AP == "" || a.DeviceKey != b.DeviceKey {
			c.Reason = "attachment_incomplete"
		} else if a.AP != b.AP {
			c.add("ap", a, b, a.AP, b.AP)
		}
	}
	if before.VLAN <= 0 || after.VLAN <= 0 {
		c.Reason = "attachment_incomplete"
	} else if before.VLAN != after.VLAN {
		c.add("vlan", before, after, strconv.Itoa(before.VLAN), strconv.Itoa(after.VLAN))
	}
	switch {
	case len(c.Changes) != 0:
		c.Status = "changed"
	case c.Reason == "":
		c.Status = "unchanged"
	}
}

func (c *endpointComparison) add(field string, a, b DiagnosticStep, old, now string) {
	value := func(st DiagnosticStep, v string) endpointValue {
		return endpointValue{Value: v, Module: st.Module, Collection: st.Collection, DeviceKey: st.DeviceKey,
			ObservationID: st.ObservationID, ObservedAt: st.ObservedAt}
	}
	c.Changes = append(c.Changes, endpointChange{Field: field, Before: value(a, old), After: value(b, now)})
}
