package suite

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/wireless"
)

func endpointFixtureMember(t *testing.T, d device.Device, at time.Time, raw ...string) store.Member {
	t.Helper()
	plan := ops.CommandSet{}
	inputs := capture.Capture{Host: d.Mgmt}
	var dims []evidence.Dimension
	for _, block := range raw {
		cmd, _, _ := strings.Cut(block, "\n")
		for _, dim := range map[string][]evidence.Dimension{
			"display wlan client verbose": {wireless.DimensionClients},
			"display wlan ap all verbose": {wireless.DimensionAccessPoints},
			"show mac address-table":      {swtele.DimMAC},
			"show interface":              {swtele.DimInterfaces, swtele.DimAddresses},
			"show lldp neighbors detail":  {swtele.DimNeighbors},
			"show ip arp vrf all":         {swtele.DimARP},
		}[cmd] {
			plan[dim] = []string{cmd}
			dims = append(dims, dim)
		}
		inputs.Outputs = append(inputs.Outputs, capture.Output{Command: cmd, Raw: block, RecordedAt: at})
	}
	r := ops.Receipt(d, plan, dims, inputs, cache.SourceCollected, nil)
	r.Stored = true
	m, err := store.AttestedMember(r, inputs)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDiagnoseAccessProof(t *testing.T) {
	root := diagnosisRoot(t)
	at := time.Now().UTC().Add(-time.Minute)
	edge := endpointFixtureMember(t, device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "cisco_nxos"}, at,
		"show mac address-table\n* 100 0200.5e10.0001 dynamic 0 F F Eth1/1\n",
		"show interface\nEthernet1/1 is up\nadmin state is up, Dedicated Interface\n  Port mode is access\nEthernet1/2 is up\nadmin state is up, Dedicated Interface\n  Port mode is trunk\n",
		"show lldp neighbors detail\nChassis id: 0200.5e20.0010\nSystem Name: AP-1\nPort id: Eth0\nLocal Port id: Eth1/1\nEnabled Capabilities: W\nChassis id: 0200.0000.0020\nSystem Name: core\nPort id: Eth1/3\nLocal Port id: Eth1/2\nEnabled Capabilities: B,R\n")
	core := endpointFixtureMember(t, device.Device{ID: "core", Name: "core", Mgmt: netip.MustParseAddr("192.0.2.3"), Platform: "cisco_nxos"}, at,
		"show interface\nEthernet1/3 is up\nadmin state is up, Dedicated Interface\n  Port mode is trunk\nVlan100 is up, line protocol is up, autostate enabled\n  Internet Address is 192.0.2.254/24\nVlan200 is up, line protocol is up, autostate enabled\n  Internet Address is 198.51.100.254/24\n",
		"show ip arp vrf all\nAddress Age MAC Address Interface Flags\n192.0.2.10 0.462022 0200.5e10.0001 Vlan100 +\n192.0.2.1 0.462022 0000.5e00.0101 Vlan100 +\n192.0.2.2 0.462022 0000.0c07.ac01 Vlan200 +\n",
		"show lldp neighbors detail\nChassis id: 0200.0000.0021\nSystem Name: edge\nPort id: Eth1/2\nLocal Port id: Eth1/3\nEnabled Capabilities: B,R\n")
	publish := func(module, id string, members ...store.Member) {
		t.Helper()
		if err := store.Publish(t.Context(), root, "lab", store.Collection{Module: module, ID: id, Started: at, Finished: at, Devices: members}); err != nil {
			t.Fatal(err)
		}
	}
	publish("swtele", "sw", edge, core)
	for _, tc := range []struct {
		name, mode, hardware, want, gap string
		vlan                            int
	}{
		{"verified", "AP", "0010", "station_mac_vlan_and_advertised_ap", "", 100},
		{"unknown", "", "0010", "ap_physical_only", "wireless.forwarding_mode_unverified", 100},
		{"central", "AC", "0010", "ap_physical_only", "wireless.controller_forwarding", 100},
		{"replaced", "AP", "0099", "", "wireless.uplink_unverified", 100},
		{"other-vlan", "AP", "0010", "", "swtele.attachment_unverified", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := endpointStationFixture(t, at, tc.name, tc.mode, tc.hardware)
			publish("wireless", tc.name, m)
			d := endpointAccess{Environment: "lab", Status: "ok"}
			q := pathRequest{Source: "192.0.2.10", SrcScope: FabricScope{VLAN: tc.vlan}}
			l, err := d.inspectAccess(t.Context(), filepath.Join(root, "lab.sqlite"), q, map[string]pathCollection{"wireless": {ID: tc.name}, "swtele": {ID: "sw"}}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			var ap string
			var uplink bool
			for _, s := range d.Steps {
				if s.Kind == "ap_uplink" {
					ap = s.Code
				}
				if s.Kind == "uplink" {
					uplink = s.Code == "up" && s.DeviceKey == edge.Receipt.DeviceKey() && swtele.InterfaceKey(s.Interface) == swtele.InterfaceKey("Eth1/2")
				}
			}
			if ap != tc.want || uplink != (tc.name == "verified") || tc.gap != "" && !slices.Contains(d.Gaps, tc.gap) || tc.name == "verified" && (l.AccessDeviceID != "edge" || l.GatewayVirtual["192.0.2.3/Vlan100"]["192.0.2.1"] != "vrrp" || len(l.GatewayVirtual["192.0.2.3/Vlan100"]) != 1 || !slices.Contains(l.GatewayAddresses["192.0.2.3/Vlan100"], "192.0.2.254")) {
				t.Fatalf("AP=%q uplink=%v gaps=%v access=%+v state=%+v gateways=%+v", ap, uplink, d.Gaps, l.Location, l.AccessPort, l.GatewayAddresses)
			}
		})
	}
}

func endpointStationFixture(t *testing.T, at time.Time, id, mode, hardware string) store.Member {
	t.Helper()
	m := endpointFixtureMember(t, device.Device{ID: "controller", Mgmt: netip.MustParseAddr("192.0.2.4"), Platform: "h3c_wireless"}, at,
		"display wlan client verbose\nTotal number of clients: 1\n MAC address : 0200-5e10-0001\n IPv4 address : 192.0.2.10\n AP ID : 3\n AP name : AP-1\n Radio ID : 1\n SSID : Corp\n VLAN ID : 100\n Forwarding location : "+mode+"\n<AC-1>\n",
		"display wlan ap all verbose\nTotal number of APs: 1\nTotal number of connected APs: 1\nAP name : AP-1\nAP ID : 3\nState : Run\nSerial ID : LAB-A\nMAC address : 0200-5e20-"+hardware+"\n<AC-1>\n")
	key := m.Receipt.DeviceKey()
	for _, sub := range []string{"192.0.2.10", "02:00:5e:10:00:01"} {
		m.Locations = append(m.Locations, store.Location{DeviceKey: key, ObservationID: store.ObservationID(id, key, 0), Subject: sub, Kind: "wireless_association", Location: "AP-1", ObservedAt: at})
	}
	return m
}
