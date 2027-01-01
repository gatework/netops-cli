package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

func uplinkWindowBatch(id, ap string, at time.Time) store.Collection {
	b := portTelemetry(at, id, portUp)
	m := &b.Devices[0]
	for _, s := range []portSample{
		{id: id, at: at, dimension: "mac", command: "show mac address-table", raw: " 100 0200.5e10.0001 DYNAMIC Gi1/0/1\n"},
		{id: id, at: at, dimension: "neighbors", command: "show lldp neighbors detail", raw: "----------\nLocal Intf: Gi1/0/1\nChassis id: 0200.0000.0003\nPort id: eth0\nSystem Name: " + ap + "\nEnabled capabilities: W\n"},
	} {
		sample := s.collection().Devices[0]
		m.Capture.Outputs = append(m.Capture.Outputs, sample.Capture.Outputs...)
		m.Receipt.Dimensions = append(m.Receipt.Dimensions, sample.Receipt.Dimensions...)
	}
	return b
}

func setUplinkPortTime(b store.Collection, at time.Time) {
	m := &b.Devices[0]
	m.Capture.Outputs[0].RecordedAt = at
	m.Receipt.Dimensions[0].ObservedAt = at
	m.Receipt.Dimensions[0].Commands[0].ObservedAt = at
}

func uplinkWindowStation(t *testing.T, ap string, at time.Time) ac.StationDiagnosis {
	t.Helper()
	mac, err := wireless.ParseMAC("02:00:5e:10:00:01")
	if err != nil {
		t.Fatal(err)
	}
	return ac.StationDiagnosis{AssociationVerified: true, Associations: wireless.AssociationReport{
		Subject: mac.String(), CollectionID: "ac",
		Controllers: []wireless.AssociationController{{DeviceKey: "controller", Status: evidence.StatusComplete, ObservedAt: at}},
		Candidates: []wireless.AssociationCandidate{{
			DeviceKey: "controller", ObservationID: "obs-ac", ObservedAt: at, AP: ap,
			Attachment: wireless.AssociationAttachment{MAC: wireless.MAC{2, 0, 0, 0, 0, 3}, ObservationID: "obs-ap", ObservedAt: at, Forwarding: wireless.ForwardAtAP},
			Stations:   []wireless.AssociatedStation{{MAC: mac, VLAN: 100}},
		}},
	}}
}

func replayWindowUplink(t *testing.T, station ac.StationDiagnosis, start, end time.Time, batches ...store.Collection) Diagnosis {
	t.Helper()
	root := diagnosisRoot(t)
	for _, batch := range batches {
		if err := store.Publish(t.Context(), root, "lab", batch); err != nil {
			t.Fatal(err)
		}
	}
	path, err := store.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	ctx := operator.WithDiagnosisAccess(store.WithPrivateEnvironment(t.Context(), "lab"), operator.DiagnosisAccess{StationHistory: true})
	target := station.Associations.Subject
	d := newDiagnosis(DiagnoseRequest{}, "lab", target, "")
	err = store.Read(ctx, path, func(db *sql.DB) error {
		return d.windowUplink(ctx, db, path, pathRequest{Source: target}, station, start, end)
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWindowUplink(t *testing.T) {
	const ap = "AP-PRIVATE"
	at := time.Date(2025, 12, 30, 10, 0, 0, 0, time.UTC)
	end := at.Add(time.Minute)
	station := uplinkWindowStation(t, ap, at)

	local := uplinkWindowBatch("s1", ap, at)
	portAt := at.Add(19 * time.Second)
	setUplinkPortTime(local, portAt)
	// An observation imported after the incident still proves its original instant.
	local.Started, local.Finished = end, end
	later := uplinkWindowBatch("later", "OTHER-AP", end)
	split := uplinkWindowBatch("split", ap, at)
	setUplinkPortTime(split, end)
	partial := uplinkWindowBatch("s1", ap, at)
	partial.Devices[0].Receipt.Dimensions[0].Status = evidence.StatusPartial

	inherited := uplinkWindowBatch("inherited", ap, at)
	inherited.Devices[0].Receipt.Dimensions[2].Source = cache.SourceReused
	inherited.Devices[0].Receipt.Dimensions[2].Commands[0].Source = cache.SourceReused
	conflict := uplinkWindowBatch("conflict", ap, at)
	conflict.Devices[0].Capture.Outputs[0].Identity = cache.IdentityMismatch
	conflict.Devices[0].Receipt.Identity = cache.IdentityMismatch
	conflict.Devices[0].Receipt.Dimensions[0].Identity = cache.IdentityMismatch
	conflict.Devices[0].Receipt.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch

	for _, tc := range []struct {
		name    string
		batches []store.Collection
		want    string
	}{
		{"original clocks and inclusive start", []store.Collection{local, later}, "swtele.ap_port_up"},
		{"partial interface receipt", []store.Collection{partial}, "swtele.ap_port_state_unverified"},
		{"exclusive end", []store.Collection{uplinkWindowBatch("at-end", ap, end)}, ""},
		{"interface status outside", []store.Collection{split}, ""},
		{"reused neighbor", []store.Collection{inherited}, ""},
		{"switch identity conflict", []store.Collection{conflict}, ""},
		{"other AP", []store.Collection{uplinkWindowBatch("other", "OTHER-AP", at)}, ""},
		{"multiple competing runs", []store.Collection{local, uplinkWindowBatch("second", "OTHER-AP", at)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := replayWindowUplink(t, station, at, end, tc.batches...)
			if tc.want == "" {
				if !slices.Equal(d.Gaps, []string{"wireless.uplink_unverified"}) || len(d.Steps)+len(d.Facts)+len(d.Collections)+len(d.Evidence) != 0 {
					t.Fatalf("unverified uplink escaped: %+v", d)
				}
				return
			}
			if len(d.Steps) != 1 || len(d.Facts) == 0 || d.Facts[0].Code != "swtele.ap_uplink" ||
				len(d.Collections) != 1 || d.Collections[0].ID != "s1" || !slices.Contains(d.Evidence, "s1") || !slices.Contains(d.Evidence, "obs-ac") {
				t.Fatalf("missing uplink: %+v", d)
			}
			step := d.Steps[0]
			if step.Kind != "ap_uplink" || step.Basis != "observed" || step.Interface == "" || step.VLAN != 100 || !step.ObservedAt.Equal(at) ||
				len(step.Evidence) != 5 || !slices.Contains(step.Evidence, "obs-ap") || !slices.Equal(step.Evidence, d.Facts[0].Evidence) {
				t.Fatalf("incomplete proof: %+v", step)
			}
			if tc.want == "swtele.ap_port_state_unverified" {
				if !slices.Equal(d.Gaps, []string{tc.want}) || len(d.Facts) != 1 || d.Status != "partial" {
					t.Fatalf("unverified state must preserve the attachment: %+v", d)
				}
				return
			}
			if len(d.Gaps) != 0 || len(d.Facts) != 2 {
				t.Fatalf("missing independent port proof: %+v", d)
			}
			port := d.Facts[1]
			id := store.ObservationID("s1", step.DeviceKey, 0)
			if port.Code != tc.want || !strings.Contains(port.Detail, portAt.Format(time.RFC3339Nano)) ||
				!slices.Equal(port.Evidence, []string{id}) || !slices.Contains(d.Evidence, id) {
				t.Fatalf("port state must use the interface clock and receipt: %+v", port)
			}
			wire, err := json.Marshal(d)
			if err != nil || strings.Contains(string(wire), ap) || strings.Contains(string(wire), "show lldp") {
				t.Fatal("private switch evidence escaped", err)
			}
		})
	}
}

func TestWindowUplinkAPIdentity(t *testing.T) {
	at := time.Date(2025, 12, 30, 10, 0, 0, 0, time.UTC)
	end := at.Add(time.Minute)
	for _, tc := range []struct {
		name string
		edit func(*wireless.AssociationAttachment)
	}{
		{"missing", func(a *wireless.AssociationAttachment) { *a = wireless.AssociationAttachment{} }},
		{"outside window", func(a *wireless.AssociationAttachment) { a.ObservedAt = end }},
		{"other hardware", func(a *wireless.AssociationAttachment) { a.MAC[5]++ }},
		{"unknown forwarding", func(a *wireless.AssociationAttachment) { a.Forwarding = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			station := uplinkWindowStation(t, "AP-PRIVATE", at)
			tc.edit(&station.Associations.Candidates[0].Attachment)
			d := replayWindowUplink(t, station, at, end, uplinkWindowBatch("s1", "AP-PRIVATE", at))
			if !slices.Contains(d.Gaps, "wireless.uplink_unverified") || len(d.Facts)+len(d.Steps)+len(d.Collections) != 0 {
				t.Fatalf("unproven AP registration became a verified uplink: %+v", d)
			}
		})
	}
}

func TestWindowUplinkTransitSkew(t *testing.T) {
	at := time.Date(2025, 12, 30, 10, 0, 0, 0, time.UTC)
	station := uplinkWindowStation(t, "AP-PRIVATE", at)
	edge := uplinkWindowBatch("sw1", "AP-PRIVATE", at)
	transit := uplinkWindowBatch("sw1", "sw", at.Add(-3*time.Minute)).Devices[0]
	transit.Device.ID, transit.Device.Name = "spine", "spine"
	transit.Device.Mgmt = netip.MustParseAddr("192.0.2.8")
	transit.Receipt.Device = transit.Device
	transit.Capture.Host, transit.Capture.DeviceKey = transit.Device.Mgmt, transit.Receipt.DeviceKey()
	neighbor := &transit.Capture.Outputs[2]
	neighbor.Raw = "----------\nLocal Intf: Gi1/0/1\nChassis id: 0200.0000.0009\nPort id: Gi1/0/2\nSystem Name: sw\nEnabled capabilities: B\nIP: 192.0.2.1\n"
	neighbor.RecordedAt = at.Add(3 * time.Minute)
	proof := &transit.Receipt.Dimensions[2]
	proof.ObservedAt = neighbor.RecordedAt
	proof.Commands[0].ObservedAt, proof.Commands[0].Digest = neighbor.RecordedAt, neighbor.Digest()
	edge.Devices = append(edge.Devices, transit)
	d := replayWindowUplink(t, station, at.Add(-4*time.Minute), at.Add(4*time.Minute), edge)
	if !slices.Equal(d.Gaps, []string{"swtele.ap_port_state_unverified"}) || len(d.Facts) != 1 ||
		d.Facts[0].Code != "swtele.ap_uplink" || len(d.Steps) != 1 || d.Steps[0].DeviceKey != edge.Devices[0].Receipt.DeviceKey() {
		t.Fatalf("changed attachment or promoted a transit sample to a port state: %+v", d)
	}
}

func TestWindowUplinkPortProof(t *testing.T) {
	t.Parallel()
	at := time.Date(2025, 12, 30, 10, 0, 0, 0, time.UTC)
	b := uplinkWindowBatch("switch", "AP-PRIVATE", at)
	pinned := store.VerifiedMember{Member: b.Devices[0]}
	key := pinned.Receipt.DeviceKey()
	id := store.ObservationID(b.ID, key, 0)
	step := DiagnosticStep{Collection: b.ID, DeviceKey: key, Interface: "Gi1/0/1", Evidence: []string{id}}
	l := telemetry.CollectionLocation{CollectionID: b.ID, AccessChecked: true,
		AccessPort: telemetry.PortObservation{DeviceKey: key, Interface: "GigabitEthernet1/0/1", State: "up", ObservedAt: at, Evidence: []string{id}}}
	if _, ok := windowAPPort(l, step, pinned, at, at.Add(time.Minute)); !ok {
		t.Fatal("rejected a verified long/short spelling of the same interface")
	}
	for _, tc := range []struct {
		name   string
		change func(*telemetry.PortObservation)
	}{
		{"other switch", func(p *telemetry.PortObservation) { p.DeviceKey = "other" }},
		{"other port", func(p *telemetry.PortObservation) { p.Interface = "Gi1/0/2" }},
		{"down", func(p *telemetry.PortObservation) { p.State = "down" }},
		{"unknown", func(p *telemetry.PortObservation) { p.State = "unknown" }},
		{"wrong observation", func(p *telemetry.PortObservation) { p.Evidence = []string{store.ObservationID(b.ID, key, 1)} }},
		{"wrong clock", func(p *telemetry.PortObservation) { p.ObservedAt = at.Add(time.Second) }},
	} {
		other := l
		tc.change(&other.AccessPort)
		if _, ok := windowAPPort(other, step, pinned, at, at.Add(time.Minute)); ok {
			t.Errorf("%s accepted as a port state", tc.name)
		}
	}
	// A port can be projected from several commands. Its earliest clock
	// alone cannot prove that all interface observations are in the window.
	last := at.Add(15 * time.Second)
	s := portSample{id: b.ID, at: last, command: "show interfaces status", dimension: "interfaces",
		raw: "Port         Name               Status       Vlan  Duplex  Speed  Type\nGi1/0/1      PRIVATE_SENTINEL   connected    100   full    1000   copper\n"}
	second := s.collection().Devices[0]
	lastID := store.ObservationID(b.ID, key, len(pinned.Capture.Outputs))
	pinned.Capture.Outputs = append(pinned.Capture.Outputs, second.Capture.Outputs...)
	dim := &pinned.Receipt.Dimensions[0]
	*dim = cache.SummarizeCommands(dim.Dimension, slices.Concat(dim.Commands, second.Receipt.Dimensions[0].Commands))
	l.AccessPort.Evidence = append(l.AccessPort.Evidence, lastID)
	if _, ok := windowAPPort(l, step, pinned, at, last.Add(time.Nanosecond)); ok {
		t.Fatal("accepted an interface observation outside the original attachment proof")
	}
	step.Evidence = append(step.Evidence, lastID)
	if _, ok := windowAPPort(l, step, pinned, at, last); ok {
		t.Fatal("accepted an interface observation at the exclusive end")
	}
	state, ok := windowAPPort(l, step, pinned, at, last.Add(time.Nanosecond))
	if !ok || !strings.Contains(state.Detail, at.Format(time.RFC3339Nano)) || !strings.Contains(state.Detail, last.Format(time.RFC3339Nano)) ||
		!slices.Equal(state.Evidence, []string{id, lastID}) || strings.Contains(state.Detail, "PRIVATE_SENTINEL") {
		t.Fatalf("lost the original port command interval: %+v", state)
	}
}

func TestWindowUplinkDeniedOrCanceled(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	station := uplinkWindowStation(t, "AP-PRIVATE", at)
	q := pathRequest{Source: station.Associations.Subject}
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{StationHistory: true})
	for _, tc := range []struct {
		ctx     context.Context
		account bool
	}{
		{t.Context(), false},
		{ctx, true},
		{(operator.Operation{}).WithDeviceAuthorization(ctx, func(string, device.Device) bool { return false }), false},
	} {
		d := Diagnosis{byAccount: tc.account}
		err := d.windowUplink(tc.ctx, nil, "", q, station, at, at.Add(time.Minute))
		if err != nil || !slices.Contains(d.Gaps, "wireless.uplink_unverified") {
			t.Fatal(d.Gaps, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	var d Diagnosis
	if err := d.windowUplink(canceled, nil, "", q, station, at, at.Add(time.Minute)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Exercise both native decoders, controller scope, clock boundaries and end-to-end
// privacy through the same historical entry point used by the assistant.
func TestWindowUplinkDiagnosis(t *testing.T) {
	root := diagnosisRoot(t)
	diagnosisInventory(t, primaryAC)
	const ap = "AP-PRIVATE"
	at := time.Date(2025, 12, 30, 10, 0, 0, 0, time.UTC)
	ctx := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{StationHistory: true, Account: true})
	m := stationMember("w1", ap, at)
	client := &m.Capture.Outputs[0]
	client.Raw = strings.Replace(client.Raw, "<AC-1>", " Forwarding location : AP\n<AC-1>", 1)
	m.Receipt.Dimensions[0].Commands[0].Digest = client.Digest()
	apSample := endpointFixtureMember(t, m.Device, at,
		"display wlan ap all verbose\nTotal number of APs: 1\nTotal number of connected APs: 1\nAP name : "+ap+"\nAP ID : 3\nState : Run\nSerial ID : LAB-A\nMAC address : 0200-0000-0003\n<AC-1>\n")
	m.Capture.Outputs = append(m.Capture.Outputs, apSample.Capture.Outputs...)
	m.Receipt.Dimensions = append(m.Receipt.Dimensions, apSample.Receipt.Dimensions...)
	auth := &m.Capture.Outputs[1]
	auth.Raw = strings.Replace(auth.Raw, "Authorization VLAN : 120", "Authorization VLAN : 100", 1)
	m.Receipt.Dimensions[1].Commands[0].Digest = auth.Digest()
	batch := store.Collection{Module: "wireless", ID: "w1", Started: at, Finished: at, Devices: []store.Member{m}}
	sw := uplinkWindowBatch("s1", ap, at.Add(joinWindow))
	sw.Devices[0].Device.Site = "hq"
	sw.Devices[0].Receipt.Device = sw.Devices[0].Device
	other := uplinkWindowBatch("other", "OTHER-AP", at)
	other.Devices[0].Device.Site = "branch"
	other.Devices[0].Receipt.Device = other.Devices[0].Device
	for _, b := range []store.Collection{batch, sw, other} {
		if err := store.Publish(ctx, root, "lab", b); err != nil {
			t.Fatal(err)
		}
	}
	q := DiagnoseRequest{Environment: "lab", Account: "hidden-user", Since: at.Format(time.RFC3339Nano), Until: at.Add(joinWindow + time.Nanosecond).Format(time.RFC3339Nano), Select: []string{"site=hq"}}
	result, err := Diagnose(ctx, q)
	if err != nil || len(result.Collections) != 2 || !containsClaim(result.Facts, "swtele.ap_uplink") || !containsClaim(result.Facts, "swtele.ap_port_up") ||
		slices.Contains(result.Gaps, "wireless.uplink_unverified") || slices.Contains(result.Gaps, "swtele.ap_port_state_unverified") {
		t.Fatalf("missing switch linkage: %+v %v", result, err)
	}
	wire, err := json.Marshal(result)
	if err != nil || strings.Contains(string(wire), ap) || strings.Contains(string(wire), q.Account) || strings.Contains(string(wire), "OTHER-AP") {
		t.Fatal("private data in historical diagnosis", err)
	}
	q.Until = at.Add(joinWindow).Format(time.RFC3339Nano)
	result, err = Diagnose(ctx, q)
	if err != nil || len(result.Collections) != 1 || containsClaim(result.Facts, "swtele.ap_uplink") || !slices.Contains(result.Gaps, "wireless.uplink_unverified") {
		t.Fatalf("used switch observation at exclusive end: %+v %v", result, err)
	}
}
