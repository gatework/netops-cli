package suite

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/operator"
	access "github.com/gatework/swtele/locate"
	swteleop "github.com/gatework/swtele/operator"
	ac "github.com/gatework/wireless/operator"
)

// Composite tools can also return wireless facts. Apply the same projection
// after matching peer names, before exposing the joined report to MCP.
type assistantKey struct{}

func isAssistant(ctx context.Context) bool {
	enabled, _ := ctx.Value(assistantKey{}).(bool)
	return enabled
}

func assistantCatalog() []operator.Operation {
	return assistantView(buildWithWireless(ac.AssistantOperations()))
}

func assistantView(catalog []operator.Operation) []operator.Operation {
	ops := slices.DeleteFunc(catalog, swteleop.HumanOnly)
	for i, item := range ops {
		switch item.ID {
		case "netops.path", "netops.locate", "netops.diagnose", endpointID:
			ops[i].Invoke = func(ctx context.Context, args input) (input, error) {
				return item.Invoke(context.WithValue(ctx, assistantKey{}, true), args)
			}
		}
	}
	return ops
}

func (r *pathReport) projectWireless() {
	for _, report := range r.Wireless {
		for i := range report.Candidates {
			c := &report.Candidates[i]
			c.AP = ac.APKey(c.DeviceKey, c.AP)
			for j := range c.Stations {
				s := &c.Stations[j]
				s.SSID = ""
				for k := range s.Sessions {
					session := &s.Sessions[k]
					session.APName, session.SSID, session.Username, session.Domain = "", "", "", ""
					session.Extra = nil
				}
			}
		}
	}
	if r.SWTele == nil {
		return
	}
	for _, end := range []access.Location{r.SWTele.Trace.From, r.SWTele.Trace.To} {
		for _, ports := range [][]access.Port{end.Access, end.Candidates} {
			for i := range ports {
				for j := range ports[i].Peers {
					if peer := &ports[i].Peers[j]; peer.Kind == access.PeerAP {
						peer.Name, peer.Evidence, ports[i].Desc = "", "", ""
					}
				}
			}
		}
	}
}

func (d *Diagnosis) projectStation(station ac.StationDiagnosis) {
	for i, step := range d.Steps {
		if step.AP == "" {
			continue
		}
		key := step.DeviceKey
		// The uplink belongs to the switch but AP identifiers are scoped to the controller.
		if step.Kind == "ap_uplink" && len(station.Associations.Candidates) == 1 {
			key = station.Associations.Candidates[0].DeviceKey
		}
		d.Steps[i].AP = ac.APKey(key, step.AP)
	}
}
