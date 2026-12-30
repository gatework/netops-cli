package suite

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestPathSelectsRegionalBatchBeforeTrace(t *testing.T) {
	root := diagnosisRoot(t)
	ctx := store.WithPrivateEnvironment(t.Context(), "lab")
	west := device.Device{ID: "ww", Mgmt: netip.MustParseAddr("192.0.2.1"), Site: "west"}
	east := device.Device{ID: "ee", Mgmt: netip.MustParseAddr("192.0.2.2"), Site: "east"}
	for i, devices := range [][]device.Device{{west, east}, {west}, {east}} {
		for _, module := range []string{"fabric", "swtele"} {
			when := time.Now().UTC().Add(time.Duration(i-3) * time.Minute)
			c := store.Collection{ID: module + []string{"both", "west", "east"}[i], Module: module, Started: when, Finished: when}
			for _, d := range devices {
				c.Devices = append(c.Devices, store.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceCollected, Stored: true}})
			}
			if err := store.Publish(ctx, root, "lab", c); err != nil {
				t.Fatal(err)
			}
		}
	}
	path, err := store.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	q := pathRequest{SrcScope: FabricScope{Region: "west"}}
	check := func(ctx context.Context, want string) {
		t.Helper()
		refs, err := selectPathCollections(ctx, path, q)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if len(refs) != 0 {
				t.Fatal("wrong site or unauthorized batch", refs)
			}
			return
		}
		for _, module := range []string{"fabric", "swtele"} {
			if refs[module].ID != module+want {
				t.Fatal("expected", want, "got", refs)
			}
		}
	}
	check(ctx, "west")
	check((operator.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d device.Device) bool { return d.Site != "west" }), "")
	q.DstScope.Region = "east"
	check(ctx, "both")
	q.Selector, err = device.ParseSelection(nil, []string{"id=ww"})
	if err != nil {
		t.Fatal(err)
	}
	check(ctx, "")
	q.Selector = device.Selector{}
	q.Pins = map[string]string{"fabric": "fabriceast"}
	check(ctx, "")
	q.Pins = nil
	q.SrcScope.Region = "west,site=east"
	q.DstScope.Region = ""
	check(ctx, "")
	q.SrcScope.Region = ""
	check(ctx, "east")
}
