package suite

import (
	"encoding/json"
	"strings"
	"testing"

	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

func TestAssistantPathPreservesJoinWithoutNames(t *testing.T) {
	t.Parallel()
	const name = "private-ap"
	session := wireless.AuthSession{Username: "private-user", Domain: "private-domain", SSID: "private-ssid", APName: name, AuthorizedVLAN: 23}
	station := wireless.AssociatedStation{SSID: session.SSID, Sessions: []wireless.AuthSession{session}}
	report := pathReport{SWTele: &telemetry.CollectionPath{}}
	for _, key := range []string{"ac1", "ac2"} {
		report.Wireless = append(report.Wireless, wireless.AssociationReport{Candidates: []wireless.AssociationCandidate{{DeviceKey: key, AP: name, Stations: []wireless.AssociatedStation{station}}}})
	}
	report.SWTele.Trace.From.Access = []access.Port{{Desc: name, Peers: []access.Peer{{Kind: access.PeerAP, Name: name}}}}
	report.projectWireless()
	b, err := json.Marshal(report)
	if err != nil || strings.Contains(string(b), "private-") {
		t.Fatalf("projected path: %v %s", err, b)
	}
	for _, r := range report.Wireless {
		c := r.Candidates[0]
		if c.AP != ac.APKey(c.DeviceKey, name) || c.Stations[0].Sessions[0].AuthorizedVLAN != 23 {
			t.Fatal("lost device-scoped AP key or VLAN")
		}
	}
}
