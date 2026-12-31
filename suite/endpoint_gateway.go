package suite

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	fabricop "github.com/gatework/fabric/operator"
	store "github.com/gatework/netops/v2/store/environment"
	telemetry "github.com/gatework/swtele/operator"
)

// These are hypotheses about the first hop. An SVI address, ARP entry or
// configured anycast IP cannot attest to the client's selected default route.
type gatewayCandidate struct {
	Module        string    `json:"module"`
	Collection    string    `json:"collection_id"`
	DeviceKey     string    `json:"device_key"`
	Interface     string    `json:"interface"`
	Address       string    `json:"address,omitempty"`
	Region        string    `json:"region,omitempty"`
	VRF           string    `json:"vrf,omitempty"`
	VLAN          int       `json:"vlan,omitempty"`
	VNI           int       `json:"vni,omitempty"`
	Mode          string    `json:"mode"`
	Basis         string    `json:"basis"`
	Requested     bool      `json:"matches_request,omitempty"`
	ObservedAt    time.Time `json:"observed_at"`
	Configuration string    `json:"configuration,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	SVI           string    `json:"svi,omitempty"`
	SVIAt         time.Time `json:"svi_at,omitzero"`
	VNIState      string    `json:"vni_state,omitempty"`
	VNIAt         time.Time `json:"vni_at,omitzero"`
}

func (q endpointQuery) gateways(ctx context.Context, path string, t *taskResult, s *endpointSample, l telemetry.CollectionLocation, ref store.Run, c endpointClock) error {
	// Only the user's VLAN can constrain gateway discovery. Never take the
	// AP management VLAN or a switch default route as a client observation.
	vlan := q.userVLAN(s)
	q.switchGateways(s, l, vlan, c)
	if ref.ID != "" {
		ip, _ := netip.ParseAddr(q.Source)
		report, err := fabricop.InspectFirstHop(ctx, fabricop.FirstHopRequest{Target: q.Source, DBPath: path, CollectionID: ref.ID, Region: q.SrcScope.Region, VRF: q.SourceVRF, VLAN: vlan, VNI: q.SrcScope.VNI, Selector: q.Selector})
		if err != nil && !errors.Is(err, store.ErrReplayUnavailable) {
			return err
		}
		if err != nil {
			s.gap("fabric.private_evidence_unavailable")
		}
		for _, issue := range report.Issues {
			if len(t.issues) >= 48 {
				s.gap("issues_truncated")
				break
			}
			s.gap("fabric." + issue.Code)
			t.gapAt("fabric."+issue.Code, ref.ID, issue.DeviceKey)
		}
		s.learning(ref.ID, report, c)
		if !ip.IsValid() && q.gateway == "" && vlan == 0 && q.SrcScope.VNI == 0 {
			s.gap("fabric.network_scope_required")
		} else {
			q.fabricGateways(s, ref.ID, report.Rows, ip, vlan, c)
		}
	}
	q.assessGateways(s)
	return nil
}

func (q endpointQuery) switchGateways(s *endpointSample, l telemetry.CollectionLocation, vlan int, c endpointClock) {
	members := pathReport{SWTele: &telemetry.CollectionPath{Members: l.Members}}
	scope := locationScope{vrf: q.SourceVRF}
	for _, g := range l.Location.Gateways {
		// An empty observed VRF denotes the default table in SWTele.
		if !scope.matches(locationScope{vrf: cmp.Or(g.VRF, "default")}) || vlan != 0 && g.VLAN != 0 && vlan != g.VLAN {
			continue
		}
		m, ok := members.switchMember(g.Mgmt)
		if !ok {
			s.gap("swtele.member_identity_unverified")
			continue
		}
		if reason := c.issue("swtele", m.FirstObservedAt, m.ObservedAt); reason != "" {
			s.gap("swtele." + reason)
			continue
		}
		key := g.Mgmt + "/" + g.Interface
		virtual := l.GatewayVirtual[key]
		for _, addr := range slices.Sorted(maps.Keys(virtual)) {
			s.addGateway(gatewayCandidate{Module: "swtele", Collection: l.CollectionID, DeviceKey: m.DeviceKey, Interface: g.Interface, Mode: virtual[addr], Address: addr, VRF: g.VRF, VLAN: g.VLAN, Basis: "virtual_mac", ObservedAt: m.ObservedAt, Requested: q.gateway == addr})
		}
		addresses := l.GatewayAddresses[key]
		if len(addresses) == 0 {
			addresses = []string{""}
		}
		for _, addr := range addresses {
			s.addGateway(gatewayCandidate{Module: "swtele", Collection: l.CollectionID, DeviceKey: m.DeviceKey, Interface: g.Interface, Mode: "l3_interface", Address: addr, VRF: g.VRF, VLAN: g.VLAN, Basis: "arp_holder", ObservedAt: m.ObservedAt, Requested: addr != "" && q.gateway == addr})
		}
	}
}

func (q endpointQuery) fixedGatewayNetwork() bool {
	return q.SrcScope.Region != "" && (q.SrcScope.VLAN != 0 || q.SrcScope.VNI != 0)
}

func (q endpointQuery) fabricGateways(s *endpointSample, id string, rows []fabricop.FirstHopRow, ip netip.Addr, vlan int, c endpointClock) {
	filter := locationScope{region: q.SrcScope.Region, vrf: q.SourceVRF, vni: q.SrcScope.VNI}
	type network struct {
		scope locationScope
		vlan  int
	}
	scopes := map[network]bool{}
	for _, r := range rows {
		scope := locationScope{region: r.Region, vrf: r.VRF, vni: r.VNI}
		if !filter.matches(scope) || vlan != 0 && r.VLAN != vlan {
			continue
		}
		prefix, err := netip.ParsePrefix(r.Prefix)
		requested := q.gateway != "" && q.gateway == r.Address
		sameSubnet := err == nil && prefix.Contains(ip)
		if !sameSubnet && !requested && vlan == 0 && q.SrcScope.VNI == 0 {
			continue
		}
		if reason := c.issue("baseline", r.ObservedAt, r.ObservedAt); reason != "" {
			s.gap("fabric." + reason)
			continue
		}
		// For an explicitly selected network, check uniqueness before
		// excluding unrelated addresses. A missing SVI has no subnet.
		if q.fixedGatewayNetwork() || sameSubnet || requested || !ip.IsValid() || r.Address == "" {
			scopes[network{scope, r.VLAN}] = true
		}
		g := gatewayCandidate{Module: "fabric", Collection: id, DeviceKey: r.DeviceKey, Interface: r.Interface, Mode: r.Mode, Address: r.Address, Region: r.Region, VRF: r.VRF, VNI: r.VNI, VLAN: r.VLAN, Basis: "network_scope", ObservedAt: r.ObservedAt, Requested: requested, Configuration: r.Status, Reason: r.Reason}
		if sameSubnet {
			g.Basis = "matching_subnet"
		} else if ip.IsValid() && r.Address != "" {
			s.gap("fabric.subnet_unverified")
			if !requested && !(q.fixedGatewayNetwork() && r.Status == "fail") {
				continue
			}
		}
		g.SVI, g.SVIAt = s.gatewayState(r.SVIStatus, r.SVIObservedAt, c)
		g.VNIState, g.VNIAt = s.gatewayState(r.VNIStatus, r.VNIObservedAt, c)
		s.addGateway(g)
	}
	if len(scopes) > 1 {
		s.gap("fabric.ambiguous_network")
	}
}

func (s *endpointSample) gatewayState(state string, at time.Time, c endpointClock) (string, time.Time) {
	if state == "" || state == "unknown" || at.IsZero() {
		return "unknown", time.Time{}
	}
	if issue := c.issue("fabric", at, at); issue != "" {
		s.gap("fabric." + issue)
		return "unknown", time.Time{}
	}
	for _, f := range s.Observations {
		if f.Usable && f.Step.Module != "baseline" && !contemporaneous(at, f.First, f.Last) {
			s.gap("runtime_time_skew")
		}
	}
	return state, at
}

func (s *endpointSample) addGateway(g gatewayCandidate) {
	if len(s.Gateways) >= 24 {
		s.gap("gateway_candidates_truncated")
		if !g.Requested {
			return
		}
		// Keep the first matches in collection order even when they
		// follow a full page of unrelated candidates.
		for i, prior := range slices.Backward(s.Gateways) {
			if !prior.Requested {
				s.Gateways = slices.Delete(s.Gateways, i, i+1)
				break
			}
		}
		if len(s.Gateways) >= 24 {
			return
		}
	}
	s.Gateways = append(s.Gateways, g)
}

func (q endpointQuery) assessGateways(s *endpointSample) {
	if len(s.Gateways) == 0 {
		s.gap("gateway_unobserved")
		if q.gateway != "" {
			s.gap("requested_gateway_unverified")
		}
		return
	}
	var first, last time.Time
	matched := false
	for _, g := range s.Gateways {
		matched = matched || g.Requested
		if g.Module != "fabric" {
			continue
		}
		for _, at := range []time.Time{g.SVIAt, g.VNIAt} {
			if at.IsZero() {
				continue
			}
			if first.IsZero() || first.After(at) {
				first = at
			}
			if last.Before(at) {
				last = at
			}
		}
		if g.SVI == "unknown" || g.VNIState == "unknown" {
			s.gap("fabric.gateway_runtime_unverified")
		}
	}
	if last.Sub(first) > joinWindow {
		s.gap("runtime_time_skew")
	}
	if q.gateway != "" && !matched {
		s.gap("requested_gateway_unverified")
	}
	if matched {
		s.sortRequested()
	}
	s.gap("client_default_route_unverified")
	q.gatewayFindings(s)
}

func (s *endpointSample) sortRequested() {
	slices.SortStableFunc(s.Gateways, func(a, b gatewayCandidate) int {
		if a.Requested == b.Requested {
			return 0
		}
		if a.Requested {
			return -1
		}
		return 1
	})
}

// Only a candidate in a single coherent network may affect its layer.
// A failure remains local to the named gateway, never an endpoint outage.
func (q endpointQuery) gatewayFindings(s *endpointSample) {
	// A unique, explicitly scoped network has independent configuration
	// evidence even when controller forwarding or clock skew blocks a join.
	if slices.Contains(s.Gaps, "fabric.ambiguous_network") || slices.Contains(s.Gaps, "gateway_candidates_truncated") {
		return
	}
	follow := s.canFollow()
	ip, _ := netip.ParseAddr(q.Source)
	for _, g := range s.Gateways {
		if g.Module != "fabric" {
			continue
		}
		// A pinned configuration can prove a missing or misaddressed
		// SVI even when no actual address identifies the client's hop.
		if q.fixedGatewayNetwork() && g.Configuration == "fail" {
			s.Configuration = "anomaly"
		}
		if !follow || q.gateway != "" && !g.Requested {
			continue
		}
		if g.Basis != "matching_subnet" && (!g.Requested || ip.IsValid()) {
			continue
		}
		if g.Configuration == "fail" {
			s.Configuration = "anomaly"
		} else if s.Configuration == "unknown" {
			s.Configuration = "observed"
		}
		if g.SVI == "fail" || g.VNIState == "fail" {
			s.Runtime = "anomaly"
		}
	}
}

func (q endpointQuery) userVLAN(s *endpointSample) int {
	vlan := q.SrcScope.VLAN
	if vlan == 0 && s.canFollow() {
		for _, f := range s.Observations {
			if !f.Usable || f.Step.Basis != "observed" || f.Step.VLAN == 0 || f.Step.Kind != "access" && f.Step.Kind != "association" {
				continue
			}
			if vlan != 0 && vlan != f.Step.VLAN {
				s.gap("vlan_scope_conflict")
				vlan = 0
				break
			}
			vlan = f.Step.VLAN
		}
	}
	return vlan
}
