package suite

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

// The scripted transport supplies only terminal bytes. The IOS driver, probe
// planner, snapshot store and backup reader must establish the evidence.
func TestPortCheckNativeCollections(t *testing.T) {
	root := diagnosisRoot(t)
	dev := device.Device{
		ID: "sw1", Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_ios", Vendor: "ios",
	}
	dialer := portReplayDialer(t)
	configID := collectPortConfiguration(t, root, dev, dialer)
	runtimeID := collectPortRuntime(t, root, dev, dialer)
	key := swtele.ObservationKey(dev)
	args := input{
		"environment": "lab", "port": "Gi1/0/1", "device_key": key,
		"configuration_id": configID, "runtime_id": runtimeID,
	}
	got := callPortCheck(t, args)
	latest := callPortCheck(t, currentPortArgs(args))
	if latest.Status != "ok" || latest.Result.ConfigurationID != configID || latest.Result.RuntimeID != runtimeID || !slices.Equal(latest.Evidence, got.Evidence) {
		t.Fatalf("current lookup lost native batch references: %+v", latest)
	}
	r := got.Result
	if got.Status != "ok" || len(got.Issues) != 0 || r.AdminComparison != "consistent" || r.LinkObservation != "link_up" {
		t.Fatalf("native batches did not produce an interface comparison: %+v", got)
	}
	if r.Configuration == nil || r.Configuration.ObservationID != environment.ObservationID(configID, key, 0) {
		t.Fatalf("missing configuration observation: %+v", r.Configuration)
	}
	want := make([]string, 4)
	for i := range want {
		want[i] = environment.ObservationID(runtimeID, key, i)
	}
	if r.Runtime == nil || !slices.Equal(r.Runtime.ObservationIDs, want) {
		t.Fatalf("expected all four interface probes from the selected batch: %+v", r.Runtime)
	}
	clockID := collectPortRuntime(t, root, dev, dialer, swtele.DimNTP)
	clock := inspectFixture(t, "clock", input{"environment": "lab", "current": true, "device_key": key})
	sample := clock["result"].(input)
	if clock["status"] != "ok" || sample["runtime_id"] != clockID || sample["source_comparison"] != "matched" || len(clock["evidence"].([]any)) != 3 ||
		sample["runtime"].(input)["offset_ms"] != float64(0) {
		t.Fatalf("wrong native NTP state, offset, or evidence %+v", clock)
	}
}

func portReplayDialer(t *testing.T) ops.Dialer {
	t.Helper()
	const prompt = "\r\nsw1#"
	reply := func(cmd, body string) connectortest.Step {
		return connectortest.Reply(cmd+"\n", cmd+"\r\n"+body+prompt)
	}
	session := func(reads ...connectortest.Step) []connectortest.Step {
		steps := []connectortest.Step{
			connectortest.Send(prompt), reply("terminal length 0", ""), reply("terminal width 511", ""),
		}
		steps = append(steps, reads...)
		return append(steps, connectortest.Hangup("exit\n"))
	}
	config := session(reply("show running-config",
		"hostname sw1\r\n!\r\ninterface GigabitEthernet1/0/1\r\n description PRIVATE_SENTINEL\r\n"+
			" switchport mode access\r\n no shutdown\r\n!\r\nntp server 192.0.2.2\r\nend"))
	interfaces := session(
		reply("show interfaces status",
			"Port         Name               Status       Vlan  Duplex  Speed  Type\r\n"+
				"Gi1/0/1      PRIVATE_SENTINEL   connected    10    full    1000   copper"),
		reply("show interfaces",
			"GigabitEthernet1/0/1 is up, line protocol is up\r\n"+
				"  1 packets input, 50 bytes, 0 no buffer\r\n  9 packets output, 90 bytes, 0 underruns"),
		reply("show interfaces description",
			"Interface              Status         Protocol Description\r\n"+
				"Gi1/0/1                up             up       PRIVATE_SENTINEL"),
		reply("show interfaces status err-disabled", "Port      Name               Status       Reason"),
	)
	ntp := session(
		reply("show ntp status", "Clock is synchronized, stratum 2, reference is 192.0.2.2\r\nclock offset is 0.000 msec, root delay is 0.3 msec"),
		reply("show ntp associations", "address ref clock st when poll reach delay offset disp\r\n*~192.0.2.2 192.0.2.1 1 4 64 377 0.2 -1.3 0.4"),
	)
	d, err := connector.NewDialer(connector.Options{
		Registry: drivers.Builtin(), Credentials: credential.Static{Username: "fixture", Password: secret.New("fixture")},
		Transport: connectortest.NewDialer(t, config, interfaces, ntp), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d.Port()
}

// Use the same verified read and manifest publication as Baseline's collector.
func collectPortConfiguration(t *testing.T, root string, dev device.Device, dialer ops.Dialer) string {
	t.Helper()
	ctx := t.Context()
	start := time.Now().UTC()
	files, err := store.NewBatch(t.TempDir(), start)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, files, []device.Device{dev}); err != nil {
		t.Fatal(err)
	}
	var row backup.FileReceipt
	readErr, closeErr := dialer.Open(ctx, dev, func(ctx context.Context, session ops.Session) error {
		obs, err := collection.ReadVerified(ctx, dev, session)
		if err != nil {
			return err
		}
		row, err = backup.Save(ctx, files, dev, []byte(obs.Text), obs.ObservedAt, cache.SourceCollected)
		row.SessionIdentity, row.CollectionID = obs.Identity, obs.CollectionID
		return err
	})
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(ctx, files, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	id, err := environment.PublishBackup(ctx, root, "lab", "baseline", files.Root(), start, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Run SWTele's actual probe plan. The spool captures the fresh session
// before it is merged with the local runtime cache.
func collectPortRuntime(t *testing.T, root string, dev device.Device, dialer ops.Dialer, dims ...evidence.Dimension) string {
	t.Helper()
	if len(dims) == 0 {
		dims = []evidence.Dimension{swtele.DimInterfaces}
	}
	ctx := t.Context()
	snapshots, err := snapshot.OpenDevice(t.TempDir(), dev)
	if err != nil {
		t.Fatal(err)
	}
	spool := environment.NewCaptureSpool(t.TempDir())
	t.Cleanup(func() {
		if err := spool.Close(); err != nil {
			t.Error(err)
		}
	})
	batch := environment.NewCollection("swtele", time.Now().UTC())
	receipts := make([]cache.Receipt, 0, 1)
	_, err = ops.Collect(ctx, ops.CollectRequest{
		Devices: []device.Device{dev}, Dimensions: dims,
		Probes: vendors.RuntimeProfile{}, Dialer: dialer, RequireIdentity: true, Snapshots: snapshots, Workers: 1,
		OnCapture: func(ctx context.Context, _ device.Device, c capture.Capture) error {
			return spool.Put(ctx, c)
		},
		OnReceipt: func(r cache.Receipt) { receipts = append(receipts, r) },
	})
	if err != nil {
		t.Fatal(err)
	}
	batch.Finished = time.Now().UTC()
	if err := environment.PublishStream(ctx, root, "lab", batch, spool.Members(ctx, receipts, nil)); err != nil {
		t.Fatal(err)
	}
	return batch.ID
}
