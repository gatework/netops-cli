package netops

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

var (
	errBackupArtifact = errors.New("批次中没有可核验的设备配置备份")
	errBackupIdentity = errors.New("备份设备的 ID、管理地址、平台或视图不一致")
)

func (a artifact) configuration(run runResult) bool {
	if a.Purpose != "" {
		return a.Purpose == configurationArtifact
	}
	// Older reports identify the product through the producing operation.
	switch strings.ReplaceAll(run.Operation, " ", ".") {
	case "backup.run", "backup.save", "backup.tftp", "backup.remote", "deploy.apply":
		return true
	case "collect":
		return len(run.Backups) > 0 && len(run.Receipts) == 0
	default:
		return false
	}
}

func readArtifact(ctx context.Context, root, host string) ([]byte, artifact, device.Device, error) {
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, artifact{}, device.Device{}, err
	}
	var doc struct {
		Schema    string    `json:"schema"`
		Generated any       `json:"generated"`
		Freshness any       `json:"freshness"`
		Result    runResult `json:"result"`
	}
	if err = st.ReadJSON(ctx, "report.json", 0, &doc); err != nil {
		return nil, artifact{}, device.Device{}, err
	}
	if doc.Schema != "netops/v1" && (!strings.HasPrefix(doc.Schema, "netops.") || !strings.HasSuffix(doc.Schema, ".v1")) {
		return nil, artifact{}, device.Device{}, errUsage
	}
	var dev device.Device
	for _, row := range doc.Result.Targets {
		if row.Device.Mgmt.String() == host || row.Device.ID == host {
			if dev.Mgmt.IsValid() {
				return nil, artifact{}, device.Device{}, errBackupIdentity
			}
			dev = row.Device
		}
	}
	for _, a := range doc.Result.Artifacts {
		if dev.Mgmt.IsValid() && a.Device == dev.ID && a.Durable && a.configuration(doc.Result) {
			body, e := st.Read(ctx, a.Path, 64<<20)
			if e != nil {
				return nil, a, dev, e
			}
			if string(evidence.DigestOf(body)) != a.SHA256 || len(body) != a.Bytes {
				return nil, a, dev, fmt.Errorf("artifact digest mismatch")
			}
			return body, a, dev, nil
		}
	}
	return nil, artifact{}, dev, errBackupArtifact
}
func (r Runtime) files(ctx context.Context, action string, o options, host string) error {
	if action == "export" {
		return r.exportArtifact(ctx, o, host)
	}
	if o.from == "" || o.to == "" || (o.failOn != "" && o.failOn != "changed") {
		return errUsage
	}
	a, aa, dev, e := readArtifact(ctx, o.from, host)
	if e != nil {
		return e
	}
	b, bb, other, e := readArtifact(ctx, o.to, host)
	if e != nil {
		return e
	}
	if store.DeviceKey(dev, dev.Labels["view"]) != store.DeviceKey(other, other.Labels["view"]) {
		return errBackupIdentity
	}
	changed := aa.SHA256 != bb.SHA256
	var comparison any = struct {
		Changed bool   `json:"changed"`
		From    string `json:"from_sha256"`
		To      string `json:"to_sha256"`
	}{changed, aa.SHA256, bb.SHA256}
	switch dev.Platform {
	case "h3c", "h3c_wireless", "huawei", "cisco_ios", "cisco_nxos":
		if aa.Kind == "text" && bb.Kind == "text" {
			c, e := ops.Compare(ctx, string(a), string(b), aa.Path, bb.Path, dialect(dev))
			if e != nil {
				return e
			}
			comparison, changed = c, c.Changed
		}
	}
	if o.json {
		e = term.WriteJSON(r.Out, term.Document{Schema: "netops.backup.diff.v1", Generated: r.Now().UTC(), Result: comparison})
	} else {
		e = term.Printf(r.Out, "内容变化：%t\n", changed)
		if c, ok := comparison.(ops.Comparison); ok && e == nil {
			e = term.Printf(r.Out, "%s", c.Unified)
		}
	}
	if e != nil {
		return e
	}
	if changed && o.failOn == "changed" {
		return &exitError{term.ExitFindings}
	}
	return nil
}

func (r Runtime) exportArtifact(ctx context.Context, o options, host string) error {
	if o.batch == "" || o.json && o.output == "" {
		return errUsage
	}
	body, a, _, e := readArtifact(ctx, o.batch, host)
	if e != nil {
		return e
	}
	if o.output == "" {
		n, e := r.Out.Write(body)
		if e == nil && n != len(body) {
			return fmt.Errorf("short output")
		}
		return e
	}
	if e = disk.PrepareDir(filepath.Dir(o.output)); e != nil {
		return e
	}
	rec, e := disk.WriteFile(ctx, o.output, body)
	if e != nil {
		return e
	}
	if o.json {
		return term.WriteJSON(r.Out, term.Document{Schema: "netops.backup.export.v1", Generated: r.Now().UTC(), Result: struct {
			Artifact artifact     `json:"artifact"`
			File     disk.Receipt `json:"file"`
		}{a, rec}})
	}
	return term.Printf(r.Out, "已导出：%s\n", rec.Path)
}
