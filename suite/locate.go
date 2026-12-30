package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/bam-cli/registration"
	"github.com/gatework/fabric"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/iface"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	ac "github.com/gatework/wireless/operator"
)

const maxFabricVNI = int(fabric.MaxVNI)
const maxLocationVLAN = int(fabric.MaxVLAN)

func fabricBoundaries(ctx context.Context, layout bootstrap.Env, name string) (store.Boundaries, error) {
	layout.App = "fabric"
	return store.ReadBoundaries(ctx, layout.ChangeRoot(name))
}

type locationScope struct {
	region, vrf string
	vni         int
}

type bindingProof struct {
	locationScope
	collection, device string
}

type bindingEvidence struct {
	observation string
	forwarded   bool
}

type switchBinding struct {
	switchScope
	collection, observation, device string
	observedAt                      time.Time
}

type locationQuery struct {
	switchBindings     map[string][]switchBinding
	switchDomains      map[switchScope]bool
	switchForwarded    map[string]bool
	site               string
	filter             locationScope
	boundaries         store.Boundaries
	proofs             map[string]map[bindingProof]*bindingEvidence
	domains            map[locationScope]bool
	view               string
	vlan               int
	target, collection string
	cutoff             time.Time
	doc                *taskResult
	macs               []string
	located            bool
	stale              bool
	staleDevices       map[string][]string
}

func locate(ctx context.Context, in input) (input, error) {
	result, err := readLocations(ctx, in)
	if err != nil {
		return nil, err
	}
	return result.document(), nil
}

func readLocations(ctx context.Context, in input) (*taskResult, error) {
	doc, err := pagedOutcome("locate", in)
	if err != nil {
		return nil, err
	}
	q := locationQuery{target: property(in, "target"), collection: property(in, "collection"), doc: doc, staleDevices: map[string][]string{}}
	q.site = property(in, "site")
	q.filter = locationScope{region: property(in, "region"), vrf: property(in, "vrf")}
	q.filter.vni, err = pageNumber(in, "vni", 0, 1, maxFabricVNI)
	if err != nil {
		return nil, err
	}
	q.vlan, err = pageNumber(in, "vlan", 0, 1, maxLocationVLAN)
	if err != nil {
		return nil, err
	}
	q.domains = map[locationScope]bool{}
	q.proofs = map[string]map[bindingProof]*bindingEvidence{}
	q.switchBindings = map[string][]switchBinding{}
	q.switchDomains = map[switchScope]bool{}
	q.switchForwarded = map[string]bool{}
	q.target, err = endpointAddress("target", q.target)
	if err != nil {
		return nil, err
	}
	layout, name, path, profile, err := databaseProfile(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	if q.collection == "" {
		ttl := bootstrap.DefaultFastTTL
		if profile != nil {
			ttl = profile.RuntimeTTL
			if profile.Paths.Dir != "" {
				ttl = profile.FastAge()
			}
		}
		q.cutoff = doc.generated.Add(-ttl)
		q.boundaries, err = fabricBoundaries(ctx, layout, name)
		if err != nil {
			return nil, err
		}
	}
	doc.environment = name
	ctx = store.WithPrivateEnvironment(ctx, name)
	err = store.Read(ctx, path, func(db *sql.DB) error { return q.read(ctx, db) })
	if errors.Is(err, fs.ErrNotExist) {
		q.doc.gap("environment_missing")
		return doc, nil
	}
	if err != nil {
		return nil, err
	}
	q.finish(name)
	return q.doc, nil
}

func (q *locationQuery) finish(name string) {
	if !q.located {
		q.doc.gap("no_published_location")
	}
	if q.stale {
		q.doc.gap("stale_evidence")
	}
	if q.ambiguous() {
		q.suggestScopes(name)
	} else if q.stale {
		for _, module := range slices.Sorted(maps.Keys(q.staleDevices)) {
			scope := input{}
			if module == "swtele" {
				dims := []string{"mac"}
				if _, err := netip.ParseAddr(q.target); err == nil {
					dims = append(dims, "arp")
				}
				scope["dimension"] = dims
			}
			q.doc.suggestTargets(module+".collect", name, scope, q.staleDevices[module])
		}
	}
}

func (q *locationQuery) read(ctx context.Context, db *sql.DB) error {
	var err error
	q.view, err = locationView(ctx, db)
	if err != nil {
		return err
	}
	if q.collection == "" && q.site == "" && q.vlan == 0 && q.filter == (locationScope{}) && authorizedObservation(ctx, "bam", nil) {
		if err := q.registrations(ctx, db); err != nil {
			return err
		}
	}
	if err := q.locations(ctx, db, q.target); err != nil {
		return err
	}
	if q.ambiguous() {
		q.doc.gap("scope_ambiguous")
		return nil
	}
	if len(q.proofs) > 1 || len(q.switchBindings) > 1 {
		q.doc.gap("mac_binding_conflict")
		return nil
	}
	slices.Sort(q.macs)
	for _, mac := range slices.Compact(q.macs) {
		if mac == q.target {
			continue
		}
		if err := q.locations(ctx, db, mac); err != nil {
			return err
		}
		if len(q.switchBindings[mac]) > 0 && !q.switchForwarded[mac] {
			q.doc.gap("forwarding_evidence_missing")
		}
		for _, proof := range q.proofs[mac] {
			if !proof.forwarded {
				q.doc.gap("forwarding_evidence_missing")
				break
			}
		}
	}
	return nil
}

func (q *locationQuery) add(row input, ref string, at time.Time, owner netip.Addr, binding ...string) bool {
	stale := !q.cutoff.IsZero() && at.Before(q.cutoff)
	if stale {
		q.stale = true
		module := property(row, "module")
		// Device collection has no view parameter. Only offer an exact scope.
		if owner.IsValid() && property(row, "view") == "" && (module == "wireless" || module == "fabric" || module == "swtele") {
			q.staleDevices[module] = append(q.staleDevices[module], owner.String())
		}
	}
	future := !q.cutoff.IsZero() && at.After(q.doc.generated)
	if future {
		q.doc.gapAt("time_unverified", ref, property(row, "device_key"))
	}
	row["stale"] = stale || future
	q.doc.addRow(row, append([]string{ref, property(row, "observation_id")}, binding...)...)
	return !stale && !future
}

func (q *locationQuery) registrations(ctx context.Context, db *sql.DB) error {
	lookups, err := registration.Query(ctx, db, q.target)
	if errors.Is(err, registration.ErrNoEvidence) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, l := range lookups {
		fresh := q.add(input{"module": "bam", "subject": q.target, "kind": "registration", "observed_at": l.ObservedAt, "lookup_id": l.ID, "server": l.Server, "configuration_id": l.ConfigurationID, "network_cidr": l.Network, "addresses": l.Addresses}, l.ID, l.ObservedAt, netip.Addr{})
		if fresh {
			for _, a := range l.Addresses {
				q.rememberMAC(a.MAC)
			}
		}
	}
	return nil
}

func (q *locationQuery) rememberMAC(text string) string {
	if mac, err := swtele.ParseMAC(text); err == nil && !mac.IsZero() {
		key := mac.String()
		q.macs = append(q.macs, key)
		return key
	}
	return ""
}

type locationFact struct {
	module, id, key, kind, location, at, obs, view, site string
	pinned                                               []byte
	scope                                                locationScope
	complete                                             bool
	sequence, vlan                                       int
}

// Only an explicitly attested claim may survive a later refresh of unrelated
// dimensions. Rank before filtering by subject, including empty replacements,
// failed attempts and legacy acquisitions with no coverage.
const locationScopeSQL = `
 LEFT JOIN v1_coverage v ON v.collection_id=r.collection_id AND v.device_key=r.device_key AND v.dimension=CASE
 WHEN r.module='wireless' AND l.kind='wireless_association' THEN 'clients'
 WHEN r.module='swtele' AND l.kind='mac_forwarding_port' THEN 'mac'
 WHEN r.module='swtele' AND l.kind='arp_binding' THEN 'arp'
 WHEN r.module='fabric' AND l.kind='evpn_mac_ip' THEN 'mac_ips'
 WHEN r.module='fabric' AND l.kind IN ('mac_forwarding_port','evpn_remote_vtep','vpc_peer_port') THEN 'macs' END
 WHERE l.subject COLLATE NOCASE IN (?2,?3)
 AND (r.rank=1 OR (v.status='complete' AND v.source NOT IN ('fallback','unavailable')
 AND v.observed_at=l.observed_at AND NOT EXISTS(
  SELECT 1 FROM ranked n LEFT JOIN v1_coverage nv USING(collection_id,device_key)
  WHERE n.module=r.module AND n.device_key=r.device_key AND n.rank<r.rank
  AND (nv.dimension IS NULL OR (nv.dimension=v.dimension AND nv.status<>'not_requested'))
 )))`

func (q *locationQuery) locations(ctx context.Context, db *sql.DB, subject string) error {
	// The suite normalizes MACs to colon notation. Fabric stores dotted MACs.
	// Match both on disk without rewriting an immutable collection.
	alternate := subject
	if mac, ok := iface.ParseMAC(subject); ok {
		alternate = mac.Dotted()
	}
	join := "JOIN " + q.view + " l USING(collection_id,device_key)"
	claims, err := authorizedClaims(ctx, db, device.Selector{}, join+locationScopeSQL, q.collection, subject, alternate)
	if err != nil {
		return err
	}
	if claims.unverified {
		q.doc.gap("observation_unverified")
	}
	if len(claims.refs) == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx, currentMembers+`SELECT r.module,l.collection_id,l.kind,l.location,l.observed_at,coalesce(l.observation_id,''),r.device_key,d.view,d.site,p.device_json,
 coalesce(l.region,''),coalesce(l.vrf,''),coalesce(l.vni,0),coalesce(l.vlan,0),
 coalesce(o.status='complete' AND o.observed_at=l.observed_at,0),coalesce(o.sequence,-1)
 FROM ranked r `+join+` JOIN v1_devices d USING(device_key)
 LEFT JOIN private_members p USING(collection_id,device_key)
 LEFT JOIN v1_observations o ON o.collection_id=l.collection_id AND o.device_key=l.device_key AND o.observation_id=l.observation_id
 `+locationScopeSQL+`
 ORDER BY l.observed_at DESC,r.module,l.location,r.device_key,l.kind,l.observation_id,l.region,l.vrf,l.vni,l.vlan`, q.collection, subject, alternate)
	if err != nil {
		return fmt.Errorf("locate: read observations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var f locationFact
		if err := rows.Scan(&f.module, &f.id, &f.kind, &f.location, &f.at, &f.obs, &f.key, &f.view, &f.site, &f.pinned, &f.scope.region, &f.scope.vrf, &f.scope.vni, &f.vlan, &f.complete, &f.sequence); err != nil {
			return fmt.Errorf("locate: decode observation: %w", err)
		}
		ref := store.MemberRef{CollectionID: f.id, DeviceKey: f.key}
		if _, ok := claims.devices[ref]; !ok {
			continue
		}
		if claims.conflicts[ref] {
			if q.matchesLocation(subject, f) {
				q.doc.gapAt("identity_conflict", f.id, f.key)
			}
			continue
		}
		q.recordLocation(ctx, subject, f)
	}
	return errors.Join(rows.Err())
}

func (q *locationQuery) recordLocation(ctx context.Context, subject string, f locationFact) {
	d, ok := historicalDevice(f.pinned)
	if !ok || !authorizedDevice(ctx, f.module, d) {
		return
	}
	if d.ID != "" {
		f.site, f.view = d.Site, d.Labels["view"]
	}
	if q.site != "" && q.site != f.site || !q.matchesLocation(subject, f) {
		return
	}
	if f.module == "wireless" && isAssistant(ctx) {
		f.location = ac.APKey(f.key, f.location)
	}
	q.recordAuthorized(subject, f, d)
}

func (q *locationQuery) recordAuthorized(subject string, f locationFact, d device.Device) {
	proof := bindingProof{f.scope, f.id, f.key}
	var binding *bindingEvidence
	hasARP := f.module == "swtele" && len(q.switchBindings[subject]) > 0
	if subject != q.target && !hasARP && (f.module == "fabric" || len(q.proofs[subject]) > 0) {
		// Do not use the same MAC on a different device, collection, or
		// routing domain as a forwarding witness for the queried IP.
		binding = q.proofs[subject][proof]
		if f.module != "fabric" || binding == nil {
			return
		}
	}
	t, err := time.Parse(time.RFC3339Nano, f.at)
	if err != nil || t.IsZero() {
		q.doc.gapAt("invalid_observed_at", f.id, f.key)
		return
	}
	if f.module == "fabric" && !q.verifyFabric(f, d, subject, t) {
		return
	}
	if binding != nil && f.obs == binding.observation {
		return
	}
	q.located = true
	row := f.row(subject)
	if f.module == "swtele" && d.ID != "" {
		row["device_id"] = d.ID
	}
	if binding != nil {
		if q.add(row, f.id, t, d.Mgmt, binding.observation) {
			binding.forwarded = true
		}
		return
	}
	if subject != q.target && hasARP {
		if q.forwardSwitch(subject, f, row, t, d.Mgmt) {
			q.switchForwarded[subject] = true
		}
		return
	}
	if !q.add(row, f.id, t, d.Mgmt) || subject != q.target {
		return
	}
	if f.module == "fabric" {
		q.bindLocation(f, proof)
		return
	}
	if f.module == "swtele" {
		q.switchDomains[f.switchScope()] = true
		if f.kind == "arp_binding" {
			q.bindSwitch(f, t)
		}
	}
}

func (q *locationQuery) bindSwitch(f locationFact, at time.Time) {
	key := q.rememberMAC(f.location)
	if key == "" {
		q.doc.gapAt("invalid_mac_binding", f.id, f.key)
		return
	}
	q.switchBindings[key] = append(q.switchBindings[key], switchBinding{f.switchScope(), f.id, f.obs, f.key, at})
}

// ARP and forwarding tables can be on different switches, but a join must
// keep its original IP witness even when pagination separates the two rows.
func (q *locationQuery) forwardSwitch(subject string, f locationFact, row input, at time.Time, owner netip.Addr) bool {
	reason := "swtele.mixed_collection"
	for _, arp := range q.switchBindings[subject] {
		if arp.collection != f.id {
			continue
		}
		if arp.vlan != 0 && f.vlan != 0 && arp.vlan != f.vlan {
			reason = "swtele.vlan_conflict"
			continue
		}
		if arp.conflicts(f.switchScope()) {
			reason = "swtele.scope_conflict"
			continue
		}
		if !contemporaneous(arp.observedAt, at) {
			reason = "swtele.time_unverified"
			continue
		}
		if arp.vlan == 0 || f.vlan == 0 {
			row["incomplete"] = true
			q.doc.gapAt("swtele.vlan_unverified", f.id, f.key)
		}
		if arp.device != f.key && arp.incomplete(f.switchScope()) {
			row["incomplete"] = true
			q.doc.gapAt("swtele.scope_incomplete", f.id, f.key)
		}
		return q.add(row, f.id, at, owner, arp.observation)
	}
	q.doc.gapAt(reason, f.id, f.key)
	return false
}

func (f locationFact) row(subject string) input {
	row := input{"module": f.module, "collection_id": f.id, "device_key": f.key, "view": f.view, "site": f.site, "subject": subject, "kind": f.kind, "location": f.location, "observed_at": f.at, "observation_id": f.obs}
	if f.scope.region != "" {
		row["region"] = f.scope.region
	}
	if f.scope.vrf != "" {
		row["vrf"] = f.scope.vrf
	}
	if f.vlan != 0 {
		row["vlan"] = f.vlan
	}
	if f.scope.vni != 0 {
		row["vni"] = f.scope.vni
	}
	return row
}

func (q *locationQuery) verifyFabric(f locationFact, d device.Device, subject string, at time.Time) bool {
	if reason := q.boundaries.Reason(f.key, at); reason != "" {
		q.doc.gapAt("fabric."+reason, f.id, f.key)
		return false
	}
	if !f.verified(d, subject) || f.scope.vni < 0 || f.scope.vni > maxFabricVNI {
		q.doc.gapAt("observation_unverified", f.id, f.key)
		return false
	}
	return true
}

func (f locationFact) verified(d device.Device, subject string) bool {
	if !d.Mgmt.IsValid() || cache.DeviceKey(d, f.view) != f.key || !f.complete || f.sequence < 0 || f.obs != store.ObservationID(f.id, f.key, f.sequence) {
		return false
	}
	if _, err := netip.ParseAddr(subject); err == nil {
		return f.kind == "evpn_mac_ip"
	}
	return f.location != "" && (f.kind == "mac_forwarding_port" || f.kind == "evpn_remote_vtep" || f.kind == "vpc_peer_port")
}

func (q *locationQuery) bindLocation(f locationFact, proof bindingProof) {
	if f.scope.region == "" || f.scope.vni == 0 || (f.kind == "evpn_mac_ip" && f.scope.vrf == "") {
		q.doc.gapAt("routing_scope_incomplete", f.id, f.key)
		return
	}
	q.domains[f.scope] = true
	if f.kind != "evpn_mac_ip" {
		return
	}
	key := q.rememberMAC(f.location)
	if key == "" {
		q.doc.gapAt("invalid_mac_binding", f.id, f.key)
		return
	}
	if q.proofs[key] == nil {
		q.proofs[key] = make(map[bindingProof]*bindingEvidence)
	}
	q.proofs[key][proof] = &bindingEvidence{observation: f.obs}
}

func (s locationScope) matches(got locationScope) bool {
	return (s.region == "" || s.region == got.region) && (s.vrf == "" || s.vrf == got.vrf) && (s.vni == 0 || s.vni == got.vni)
}

// Missing historical identities can only be disclosed under whole-module grants.
func authorizedObservation(ctx context.Context, module string, pinned []byte) bool {
	d, ok := historicalDevice(pinned)
	return ok && authorizedDevice(ctx, module, d)
}

func historicalDevice(pinned []byte) (device.Device, bool) {
	var d device.Device
	if len(pinned) > 0 && json.Unmarshal(pinned, &d) != nil {
		return device.Device{}, false
	}
	return d, true
}

func authorizedDevice(ctx context.Context, module string, d device.Device) bool {
	allow := operator.DeviceAuthorization(ctx)
	return allow == nil || allow(module, d)
}
