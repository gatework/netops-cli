package suite

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	ac "github.com/gatework/wireless/operator"
)

const (
	locateIP  = "192.0.2.25"
	locateMAC = "0011.2233.aabb"
)

type locationFixture struct {
	root string
	at   time.Time
}

func newLocationFixture(t *testing.T) locationFixture {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GATEWORK_HOME", "")
	t.Setenv("GATEWORK_DATA_HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	return locationFixture{bootstrap.VersionedDir(home), time.Now().UTC()}
}

func (f locationFixture) publish(t *testing.T, id string, members ...store.Member) {
	t.Helper()
	if err := store.Publish(t.Context(), f.root, "lab", store.Collection{ID: id, Module: "fabric", Started: f.at, Finished: f.at, Devices: members}); err != nil {
		t.Fatal(err)
	}
}

// Fabric publishes Cisco dotted MACs and a distinct raw command witness for
// each of the IP binding and forwarding observations.
func (f locationFixture) member(t *testing.T, id, addr, region, vrf string, vni uint32) store.Member {
	t.Helper()
	d := device.Device{ID: addr, Mgmt: netip.MustParseAddr(addr), Platform: "cisco_nxos", Site: region, Labels: map[string]string{"view": "default"}}
	c := capture.Capture{Host: d.Mgmt}
	var commands []cache.CommandReceipt
	for _, cmd := range []string{"show l2route evpn mac-ip all", "show mac address-table"} {
		o := capture.Output{Command: cmd, Raw: "table", RecordedAt: f.at}
		c.Outputs = append(c.Outputs, o)
		commands = append(commands, cache.CommandReceipt{Command: cmd, Digest: o.Digest(), ObservedAt: f.at, Source: cache.SourceCollected})
	}
	r := cache.Receipt{Device: d, Stored: true, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{cache.SummarizeCommands("commands", commands)}}
	m, err := store.AttestedMember(r, c)
	if err != nil {
		t.Fatal(err)
	}
	key := r.DeviceKey()
	location := func(i int, kind, subj, where string) store.Location {
		return store.Location{DeviceKey: key, ObservationID: store.ObservationID(id, key, i), Kind: kind, Subject: subj, Location: where, ObservedAt: f.at, Region: region, VRF: vrf, VNI: vni}
	}
	m.Locations = []store.Location{location(0, "evpn_mac_ip", locateIP, locateMAC), location(1, "mac_forwarding_port", locateMAC, "Eth1/1")}
	return m
}

func locateRows(ctx context.Context, t *testing.T, in input, status string, count int, issues ...string) ([]input, []string) {
	t.Helper()
	doc, err := locate(ctx, in)
	if err != nil {
		t.Fatalf("%v: %v", in, err)
	}
	rows := doc["result"].([]input)
	if doc["status"] != status || len(rows) != count {
		t.Fatalf("query=%v want %s/%d got %+v", in, status, count, doc)
	}
	for _, code := range issues {
		if !slices.ContainsFunc(doc["issues"].([]input), func(issue input) bool { return issue["code"] == code }) {
			t.Fatalf("missing %s: %v", code, doc)
		}
	}
	return rows, doc["evidence"].([]string)
}

func TestLocateFabricRoutingScope(t *testing.T) {
	f := newLocationFixture(t)
	a := f.member(t, "run", "192.0.2.1", "west", "blue", 10100)
	b := f.member(t, "run", "192.0.2.2", "west", "red", 10100)
	c := f.member(t, "run", "192.0.2.3", "east", "blue", 10100)
	d := f.member(t, "run", "192.0.2.4", "west", "blue", 10200)
	f.publish(t, "run", a, b, c, d)
	ctx := t.Context()
	for _, tc := range []struct {
		in input
		n  int
	}{
		{input{"target": locateIP}, 4},
		{input{"target": locateIP, "region": "west", "vni": 10100}, 2},
		{input{"target": locateIP, "vrf": "blue", "vni": 10100}, 2},
		{input{"target": locateIP, "region": "west", "vrf": "blue"}, 2},
	} {
		rows, _ := locateRows(ctx, t, tc.in, "partial", tc.n, "scope_ambiguous")
		for _, row := range rows {
			if row["kind"] != "evpn_mac_ip" {
				t.Fatalf("ambiguous IP expanded to %v", row)
			}
		}
	}
	in := input{"target": locateIP, "region": "west", "vrf": "blue", "vni": 10100}
	rows, refs := locateRows(ctx, t, in, "ok", 2)
	key := a.Receipt.DeviceKey()
	if rows[1]["location"] != "Eth1/1" || rows[1]["device_key"] != key || rows[1]["vrf"] != "blue" || rows[1]["region"] != "west" || rows[1]["vni"] != 10100 || len(refs) != 3 {
		t.Fatalf("scope: %v %v", rows, refs)
	}
	in["offset"], in["limit"] = 1, 1
	rows, refs = locateRows(ctx, t, in, "ok", 1)
	if rows[0]["location"] != "Eth1/1" || !slices.Contains(refs, store.ObservationID("run", key, 0)) || !slices.Contains(refs, store.ObservationID("run", key, 1)) {
		t.Fatalf("page lost its binding proof: %v", refs)
	}
	for _, mac := range []string{"00:11:22:33:AA:BB", locateMAC} {
		locateRows(ctx, t, input{"target": mac, "region": "west", "vrf": "red"}, "ok", 1)
	}
	// Authorization applies before computing ambiguity or expanding the MAC.
	visible := (operator.Operation{}).WithDeviceAuthorization(ctx, func(module string, dev device.Device) bool { return module == "fabric" && dev.Mgmt == a.Device.Mgmt })
	locateRows(visible, t, input{"target": locateIP}, "ok", 2)
}

func TestLocateFabricRequiresOneMemberAndRun(t *testing.T) {
	f := newLocationFixture(t)
	a := f.member(t, "bindings", "192.0.2.1", "west", "blue", 10100)
	b := f.member(t, "bindings", "192.0.2.2", "west", "blue", 10100)
	a.Locations = a.Locations[:1]
	b.Locations = b.Locations[1:]
	f.publish(t, "bindings", a, b)
	locateRows(t.Context(), t, input{"target": locateIP}, "partial", 1, "forwarding_evidence_missing")
	// A later run of a different member cannot fill the original gap.
	f.at = f.at.Add(time.Second)
	next := f.member(t, "another", "192.0.2.2", "west", "blue", 10100)
	next.Locations = next.Locations[1:]
	f.publish(t, "another", next)
	locateRows(t.Context(), t, input{"target": locateIP}, "partial", 1, "forwarding_evidence_missing")
	f.at = f.at.Add(time.Second)
	current := f.member(t, "replacement", "192.0.2.1", "west", "blue", 10100)
	current.Locations = current.Locations[1:]
	f.publish(t, "replacement", current)
	// The same member has a port in its latest batch and a binding only
	// in the older batch. Neither query can combine the two.
	locateRows(t.Context(), t, input{"target": locateIP}, "partial", 0, "no_published_location")
	locateRows(t.Context(), t, input{"target": locateIP, "collection": "bindings"}, "partial", 1, "forwarding_evidence_missing")
}

func TestLocateFabricRejectsUnprovedLinks(t *testing.T) {
	for _, tc := range []struct {
		name      string
		breakLink func(*store.Member)
		n         int
		issue     string
	}{
		{"no_region", func(m *store.Member) { m.Locations[0].Region = "" }, 1, "routing_scope_incomplete"},
		{"no_vrf", func(m *store.Member) { m.Locations[0].VRF = "" }, 1, "routing_scope_incomplete"},
		{"no_vni", func(m *store.Member) { m.Locations[0].VNI = 0 }, 1, "routing_scope_incomplete"},
		{"other_vrf", func(m *store.Member) { m.Locations[1].VRF = "red" }, 1, "forwarding_evidence_missing"},
		{"other_region", func(m *store.Member) { m.Locations[1].Region = "east" }, 1, "forwarding_evidence_missing"},
		{"other_vni", func(m *store.Member) { m.Locations[1].VNI = 10200 }, 1, "forwarding_evidence_missing"},
		{"no_binding_observation", func(m *store.Member) { m.Locations[0].ObservationID = "" }, 0, "observation_unverified"},
		{"no_port_observation", func(m *store.Member) { m.Locations[1].ObservationID = "" }, 1, "observation_unverified"},
		{"same_observation", func(m *store.Member) { m.Locations[1].ObservationID = m.Locations[0].ObservationID }, 1, "forwarding_evidence_missing"},
		{"false_timestamp", func(m *store.Member) { m.Locations[1].ObservedAt = m.Locations[1].ObservedAt.Add(time.Second) }, 1, "observation_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLocationFixture(t)
			m := f.member(t, "run", "192.0.2.1", "west", "blue", 10100)
			tc.breakLink(&m)
			f.publish(t, "run", m)
			locateRows(t.Context(), t, input{"target": locateIP}, "partial", tc.n, tc.issue)
		})
	}
}

func TestLocateFabricHistoricalScopeAndLegacyView(t *testing.T) {
	f := newLocationFixture(t)
	f.at = f.at.Add(-72 * time.Hour)
	old := f.member(t, "old", "192.0.2.1", "west", "blue", 10100)
	f.publish(t, "old", old)
	ctx := t.Context()
	locateRows(ctx, t, input{"target": locateIP}, "partial", 1, "stale_evidence")
	f.at = time.Now().UTC()
	f.publish(t, "new", f.member(t, "new", "192.0.2.1", "east", "red", 10100))
	in := input{"target": locateIP, "collection": "old", "region": "west", "vrf": "blue"}
	rows, _ := locateRows(ctx, t, in, "ok", 2)
	for _, r := range rows {
		if r["site"] != "west" || r["collection_id"] != "old" || r["stale"] != false {
			t.Fatalf("mixed history %v", r)
		}
	}
	locateRows(ctx, t, input{"target": locateIP, "region": "west"}, "partial", 0, "no_published_location")
	path, err := store.Path(f.root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, "DROP VIEW v2_locations"); return err }); err != nil {
		t.Fatal(err)
	}
	locateRows(ctx, t, input{"target": locateIP, "collection": "old"}, "partial", 1, "routing_scope_incomplete")
	locateRows(ctx, t, in, "partial", 0, "no_published_location")
}

func TestLocateFabricConflictingBindingsAndFailedEvidence(t *testing.T) {
	f := newLocationFixture(t)
	a := f.member(t, "run", "192.0.2.1", "west", "blue", 10100)
	b := f.member(t, "run", "192.0.2.2", "west", "blue", 10100)
	b.Locations[0].Location = "0011.2233.4455"
	b.Locations[1].Subject = "0011.2233.4455"
	f.publish(t, "run", a, b)
	ctx := t.Context()
	locateRows(ctx, t, input{"target": locateIP}, "partial", 2, "mac_binding_conflict")

	path, err := store.Path(f.root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE observations SET status='failed' WHERE observation_id IN (?,?)", a.Locations[1].ObservationID, b.Locations[0].ObservationID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ := locateRows(ctx, t, input{"target": locateIP}, "partial", 1, "observation_unverified", "forwarding_evidence_missing")
	if rows[0]["device_key"] != a.Receipt.DeviceKey() || rows[0]["kind"] != "evpn_mac_ip" {
		t.Fatalf("unverified link: %v", rows)
	}
}

func TestLocatePreservesAssistantPrivacy(t *testing.T) {
	t.Parallel()
	const name = "private-ap"
	for _, assistant := range []bool{false, true} {
		q := locationQuery{target: locateIP, doc: newOutcome("locate")}
		q.doc.limit = defaultQueryRows
		ctx := context.WithValue(t.Context(), assistantKey{}, assistant)
		q.recordLocation(ctx, locateIP, locationFact{
			module: "wireless", id: "batch", key: "device", location: name,
			kind: "wireless_client", at: "2026-01-01T00:00:00Z",
		})
		want := name
		if assistant {
			want = ac.APKey("device", name)
		}
		if len(q.doc.rows) != 1 || q.doc.rows[0]["location"] != want {
			t.Fatalf("assistant=%t: unexpected AP projection", assistant)
		}
	}
}

func TestLocatePartialRefresh(t *testing.T) {
	f := newLocationFixture(t)
	ctx := t.Context()
	publish := func(id, dim string, location bool) {
		t.Helper()
		m := f.member(t, id, "192.0.2.7", "", "", 0)
		m.Receipt.Dimensions[0].Dimension = evidence.Dimension(dim)
		if location {
			m.Locations = m.Locations[1:]
		} else {
			m.Locations = nil
		}
		if err := store.Publish(ctx, f.root, "lab", store.Collection{ID: id, Module: "swtele", Started: f.at, Finished: f.at, Devices: []store.Member{m}}); err != nil {
			t.Fatal(err)
		}
		f.at = f.at.Add(time.Millisecond)
	}
	in := input{"target": locateMAC}
	publish("forwarding", "mac", true)
	locateRows(ctx, t, in, "ok", 1)
	publish("utilization", "cpu", false)
	rows, _ := locateRows(ctx, t, in, "ok", 1)
	if rows[0]["collection_id"] != "forwarding" {
		t.Fatal(rows)
	}
	publish("empty-table", "mac", false)
	locateRows(ctx, t, in, "partial", 0, "no_published_location")
	in["collection"] = "forwarding"
	locateRows(ctx, t, in, "ok", 1)
}

func TestFabricBoundariesAcrossSuite(t *testing.T) {
	f := newLocationFixture(t)
	m := f.member(t, "test", "192.0.2.1", "west", "blue", uint32(maxFabricVNI))
	f.publish(t, "test", m)
	ctx := t.Context()
	layout, name, _, err := database(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	layout.App = "fabric"
	change := func(end time.Time) {
		t.Helper()
		if err := store.RecordChangeBoundary(ctx, layout.ChangeRoot(name), "attempt", []device.Device{m.Device}, end, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := locate(ctx, input{"target": locateIP, "vni": maxFabricVNI + 1}); err == nil {
		t.Fatal("reserved VNI selected")
	}
	locateRows(ctx, t, input{"target": locateIP, "vni": maxFabricVNI}, "ok", 2)
	for _, code := range []string{"fabric.change_pending", "fabric.change_invalidated"} {
		if code == "fabric.change_pending" {
			change(time.Time{})
		} else {
			change(f.at)
		}
		locateRows(ctx, t, input{"target": locateIP}, "partial", 0, code)
		locateRows(ctx, t, input{"target": locateIP, "collection": "test"}, "ok", 2)
		req := DiagnoseRequest{Target: locateIP, To: "192.0.2.28"}
		current, err := Diagnose(ctx, req)
		if err != nil || !slices.Contains(current.Gaps, code) {
			t.Fatalf("diagnose=%+v, err=%v", current, err)
		}
		req.Collections = []string{"fabric=test"}
		historical, err := Diagnose(ctx, req)
		if err != nil || slices.Contains(historical.Gaps, code) {
			t.Fatalf("historical=%+v, err=%v", historical, err)
		}
		path, err := networkPath(ctx, input{"source": req.Target, "destination": req.To})
		if err != nil || !slices.ContainsFunc(path["issues"].([]input), func(issue input) bool { return issue["code"] == code }) {
			t.Fatalf("path=%+v, err=%v", path, err)
		}
	}
}

func TestLocateFutureBinding(t *testing.T) {
	f := newLocationFixture(t)
	f.at = f.at.Add(48 * time.Hour)
	f.publish(t, "future", f.member(t, "future", "192.0.2.1", "west", "blue", 10100))
	locateRows(t.Context(), t, input{"target": locateIP, "collection": "future"}, "ok", 2)
	locateRows(t.Context(), t, input{"target": locateIP}, "partial", 1, "time_unverified")
}

func TestLocateSwitchBindingEvidence(t *testing.T) {
	f := newLocationFixture(t)
	f.at = f.at.Add(-time.Minute)
	publish := func(id string, binding, forwarding bool) {
		t.Helper()
		m := f.member(t, id, "192.0.2.1", "", "", 0)
		m.Locations[0].Kind = "arp_binding"
		m.Locations[0].VLAN, m.Locations[1].VLAN = 100, 100
		m.Locations[0].Location = "00:11:22:33:aa:bb"
		m.Locations[1].Subject = m.Locations[0].Location
		cmds := m.Receipt.Dimensions[0].Commands
		m.Receipt.Dimensions = []cache.DimensionReceipt{cache.SummarizeCommands("arp", cmds[:1]), cache.SummarizeCommands("mac", cmds[1:])}
		if !binding {
			m.Locations = m.Locations[1:]
			m.Receipt.Dimensions = m.Receipt.Dimensions[1:]
			m.Capture.Outputs = m.Capture.Outputs[1:]
			m.Locations[0].ObservationID = store.ObservationID(id, m.Receipt.DeviceKey(), 0)
		}
		if !forwarding {
			m.Locations = m.Locations[:1]
			m.Receipt.Dimensions = m.Receipt.Dimensions[:1]
			m.Capture.Outputs = m.Capture.Outputs[:1]
		}
		if err := store.Publish(t.Context(), f.root, "lab", store.Collection{ID: id, Module: "swtele", Started: f.at, Finished: f.at, Devices: []store.Member{m}}); err != nil {
			t.Fatal(err)
		}
		f.at = f.at.Add(time.Second)
	}
	publish("paired", true, true)
	rows, refs := locateRows(t.Context(), t, input{"target": locateIP, "limit": 1, "offset": 1}, "ok", 1)
	if !slices.Contains(refs, store.ObservationID("paired", property(rows[0], "device_key"), 0)) {
		t.Errorf("forwarding page lost its ARP witness: %v", refs)
	}
	publish("arp", true, false)
	publish("mac", false, true)
	locateRows(t.Context(), t, input{"target": locateMAC}, "ok", 1)
	locateRows(t.Context(), t, input{"target": locateIP, "collection": "paired"}, "ok", 2)
	locateRows(t.Context(), t, input{"target": locateIP}, "partial", 1, "swtele.mixed_collection")
}

func TestLocateSwitchScopeCandidates(t *testing.T) {
	f := newLocationFixture(t)
	var members []store.Member
	for i, site := range []string{"west", "east"} {
		m := f.member(t, "paired", []string{"192.0.2.1", "192.0.2.2"}[i], site, "blue", 0)
		m.Locations[0].Kind = "arp_binding"
		m.Locations[0].VLAN, m.Locations[1].VLAN = 100, 100
		m.Locations[0].Location = "00:11:22:33:aa:bb"
		m.Locations[1].Subject = m.Locations[0].Location
		cmds := m.Receipt.Dimensions[0].Commands
		m.Receipt.Dimensions = []cache.DimensionReceipt{cache.SummarizeCommands("arp", cmds[:1]), cache.SummarizeCommands("mac", cmds[1:])}
		members = append(members, m)
	}
	if err := store.Publish(t.Context(), f.root, "lab", store.Collection{ID: "paired", Module: "swtele", Started: f.at, Finished: f.at, Devices: members}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{locateIP, locateMAC} {
		in := input{"target": target, "collection": "paired", "limit": 1}
		rows, _ := locateRows(t.Context(), t, in, "partial", 1, "scope_ambiguous")
		doc, err := locate(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		actions := doc["next_actions"].([]input)
		if len(actions) != 1 || actions[0]["operation"] != "netops.locate" {
			t.Fatalf("must offer only visible page: %v", actions)
		}
		args := actions[0]["arguments"].(input)
		if args["site"] != rows[0]["site"] || args["collection"] != "paired" || args["vrf"] != "blue" || args["vlan"] != 100 || args["environment"] != "lab" || !slices.Contains(actions[0]["cli"].([]string), "--site="+property(rows[0], "site")) {
			t.Fatalf("wrong continuation: %v", actions)
		}
		locateRows(t.Context(), t, args, "ok", 1)
	}
	filter := input{"target": locateIP, "site": "west", "vrf": "blue"}
	rows, _ := locateRows(t.Context(), t, filter, "ok", 2)
	if rows[1]["device_id"] != "192.0.2.1" || rows[1]["location"] != "Eth1/1" {
		t.Fatal(rows)
	}
	visible := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "swtele" && d.Site == "west" })
	locateRows(visible, t, input{"target": locateIP}, "ok", 2)
}

func TestSwitchBindingScopeMismatch(t *testing.T) {
	for _, tc := range []struct {
		site, vrf, issue string
		rows             int
	}{
		{"west", "blue", "", 1},
		{"east", "blue", "swtele.scope_conflict", 0},
		{"west", "red", "swtele.scope_conflict", 0},
		{"west", "", "swtele.scope_incomplete", 1},
		{"", "blue", "swtele.scope_incomplete", 1},
	} {
		q := locationQuery{doc: newOutcome("locate"), switchBindings: map[string][]switchBinding{}}
		now := time.Now()
		q.bindSwitch(locationFact{key: "core", vlan: 100, id: "run", site: "west", scope: locationScope{vrf: "blue"}, location: locateMAC}, now)
		q.forwardSwitch(q.macs[0], locationFact{key: "edge", vlan: 100, id: "run", site: tc.site, scope: locationScope{vrf: tc.vrf}}, input{}, now, netip.Addr{})
		if q.doc.total != tc.rows || tc.issue != "" && (len(q.doc.issues) != 1 || q.doc.issues[0]["code"] != tc.issue) || tc.issue == "" && len(q.doc.issues) != 0 {
			t.Errorf("%+v got rows %d issues %v", tc, q.doc.total, q.doc.issues)
		}
	}
}

func TestSwitchPreviewDoesNotBroaden(t *testing.T) {
	doc := newOutcome("locate")
	oversized := make([]string, 51)
	for i := range oversized {
		oversized[i] = "id=sw" + strconv.Itoa(i)
	}
	for _, scope := range []input{nil, {"select": []string{"id=sw1"}, "collection": "historical"}, {"select": oversized}} {
		doc.suggest("swtele.collect", "lab", scope)
	}
	if len(doc.next) != 0 {
		t.Fatalf("unexpected suggestions %v", doc.next)
	}
	doc.suggest("swtele.collect", "lab", input{"select": []string{"192.0.2.5"}, "dimension": []string{"mac", "arp"}})
	if len(doc.next) != 1 {
		t.Fatalf("expected one preview: %v", doc.next)
	}
	argv := doc.next[0]["cli"].([]string)
	if len(argv) < 3 || !slices.Equal(argv[:3], []string{"netops", "swtele", "collect"}) || !slices.Contains(argv, "--dry-run") || !slices.Contains(argv, "--dimension=mac") || !slices.Contains(argv, "--dimension=arp") {
		t.Fatalf("preview lost its scope: %v", argv)
	}
}

func TestLocateSwitchVLANWitness(t *testing.T) {
	for _, tc := range []struct {
		name   string
		vlan   int
		status string
		count  int
		issue  string
	}{
		{"matching", 100, "ok", 2, ""},
		{"other VLAN", 200, "partial", 1, "swtele.vlan_conflict"},
		{"missing", 0, "partial", 2, "swtele.vlan_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLocationFixture(t)
			m := f.switchMember(t, "run")
			m.Locations[1].VLAN = tc.vlan
			f.publishSwitch(t, "run", m)
			var issues []string
			if tc.issue != "" {
				issues = append(issues, tc.issue)
			}
			rows, _ := locateRows(t.Context(), t, input{"target": locateIP, "vrf": "blue"}, tc.status, tc.count, issues...)
			if tc.vlan == 0 && rows[1]["incomplete"] != true {
				t.Fatal("missing VLAN shown as proven")
			}
			if tc.vlan == 100 {
				locateRows(t.Context(), t, input{"target": locateIP, "vlan": 100, "vrf": "blue"}, "ok", 2)
				locateRows(t.Context(), t, input{"target": locateIP, "vlan": 200}, "partial", 0, "no_published_location")
			}
		})
	}
}

func (f locationFixture) switchMember(t *testing.T, id string) store.Member {
	t.Helper()
	m := f.member(t, id, "192.0.2.1", "west", "blue", 0)
	m.Locations[0].Kind = "arp_binding"
	m.Locations[0].Location = "00:11:22:33:aa:bb"
	m.Locations[0].VLAN = 100
	m.Locations[1].Subject = m.Locations[0].Location
	m.Locations[1].VRF = ""
	m.Locations[1].VLAN = 100
	cmds := m.Receipt.Dimensions[0].Commands
	m.Receipt.Dimensions = []cache.DimensionReceipt{cache.SummarizeCommands("arp", cmds[:1]), cache.SummarizeCommands("mac", cmds[1:])}
	return m
}

func (f locationFixture) publishSwitch(t *testing.T, id string, m store.Member) {
	t.Helper()
	if err := store.Publish(t.Context(), f.root, "lab", store.Collection{ID: id, Module: "swtele", Started: f.at, Finished: f.at, Devices: []store.Member{m}}); err != nil {
		t.Fatal(err)
	}
}

func TestLocateSwitchVLANLegacy(t *testing.T) {
	f := newLocationFixture(t)
	f.publishSwitch(t, "run", f.switchMember(t, "run"))
	ctx := t.Context()
	path, err := store.Path(f.root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, drop := range []string{"DROP VIEW v3_locations", "DROP VIEW v2_locations"} {
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, drop); return err }); err != nil {
			t.Fatal(err)
		}
		rows, _ := locateRows(ctx, t, input{"target": locateIP}, "partial", 2, "swtele.vlan_unverified")
		if rows[1]["vlan"] != nil || rows[1]["incomplete"] != true {
			t.Fatal("legacy VLAN invented", rows)
		}
		if (rows[0]["vrf"] == "blue") != (drop == "DROP VIEW v3_locations") {
			t.Fatal("wrong view", rows)
		}
		locateRows(ctx, t, input{"target": locateIP, "vlan": 100}, "partial", 0, "swtele.vlan_unverified")
	}
}

func TestLocateSwitchVLANAmbiguity(t *testing.T) {
	f := newLocationFixture(t)
	m := f.switchMember(t, "run")
	other := slices.Clone(m.Locations)
	other[0].VLAN, other[1].VLAN = 200, 200
	m.Locations = append(m.Locations, other...)
	f.publishSwitch(t, "run", m)
	for _, target := range []string{locateIP, locateMAC} {
		in := input{"target": target, "site": "west"}
		locateRows(t.Context(), t, in, "partial", 2, "scope_ambiguous")
		doc, err := locate(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		actions := doc["next_actions"].([]input)
		if len(actions) != 2 {
			t.Fatal("missing VLAN choices", doc)
		}
		for _, a := range actions {
			args := a["arguments"].(input)
			vlan := args["vlan"].(int)
			if !slices.Contains(a["cli"].([]string), "--vlan="+strconv.Itoa(vlan)) {
				t.Fatal(a)
			}
			want := 1
			if target == locateIP {
				want = 2
			}
			rows, _ := locateRows(t.Context(), t, args, "ok", want)
			for _, row := range rows {
				if row["vlan"] != vlan {
					t.Fatal("wrong VLAN", row)
				}
			}
		}
	}
	for _, vlan := range []int{0, 4095} {
		if _, err := locate(t.Context(), input{"target": locateIP, "vlan": vlan}); err == nil {
			t.Fatalf("accepted invalid VLAN %d", vlan)
		}
	}
}
