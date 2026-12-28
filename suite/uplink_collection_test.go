package suite

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

// Real driver planning, session identity, snapshots and publication. Only
// terminal I/O is scripted. Two rapid reads can report the same whole minute.
func TestUplinkNativeCollections(t *testing.T) {
	root := diagnosisRoot(t)
	dev := device.Device{
		ID: "sw", Name: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_ios", Vendor: "ios",
	}
	a, b := uplinkFixtures()
	b.uptime = a.uptime
	dims := uplinkDimensions()
	commands := (vendors.RuntimeProfile{}).ProbeCommands(dev, dims)
	d, err := connector.NewDialer(connector.Options{
		Registry: drivers.Builtin(), Credentials: credential.Static{Username: "fixture", Password: secret.New("fixture")},
		Transport: connectortest.NewDialer(t, a.terminal(commands), b.terminal(commands)), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	previous := collectPortRuntime(t, root, dev, d.Port(), dims...)
	current := collectPortRuntime(t, root, dev, d.Port(), dims...)
	args := input{
		"environment": "lab", "port": "Gi1/0/1", "device_key": swtele.ObservationKey(dev),
		"previous_id": previous, "runtime_id": current,
	}
	r, doc := callUplink(t, args)
	if doc["status"] != "findings" || r.CRCDelta != "2" || r.InputErrorsDelta != "3" ||
		len(doc["evidence"].([]string)) != 2*len(commands) {
		t.Fatalf("native runtime evidence failed to produce two distinct observations %+v", doc)
	}
}

func (f uplinkFixture) terminal(commands []string) []connectortest.Step {
	const prompt = "\r\nsw#"
	reply := func(cmd, body string) connectortest.Step {
		return connectortest.Reply(cmd+"\n", cmd+"\r\n"+strings.ReplaceAll(strings.TrimSpace(body), "\n", "\r\n")+prompt)
	}
	responses := map[string]string{
		"show interfaces status":              "Port         Name               Status       Vlan  Duplex  Speed  Type\nGi1/0/1      PRIVATE_SENTINEL   connected    10    full    1000   copper",
		"show interfaces description":         "Interface              Status         Protocol Description\nGi1/0/1                up             up       PRIVATE_SENTINEL",
		"show interfaces status err-disabled": "Port      Name               Status       Reason",
		"show lldp neighbors detail":          "Total entries displayed: 0",
	}
	for _, out := range f.batch().Devices[0].Capture.Outputs {
		responses[out.Command] = out.Raw
	}
	steps := []connectortest.Step{
		connectortest.Send(prompt), reply("terminal length 0", ""), reply("terminal width 511", ""),
	}
	for _, command := range commands {
		steps = append(steps, reply(command, responses[command]))
	}
	return append(steps, connectortest.Hangup("exit\n"))
}
