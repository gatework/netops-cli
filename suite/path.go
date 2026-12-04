package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	fabric "github.com/gatework/fabric/operator"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/operator"
	store "github.com/gatework/netops/store/environment"
	switchdata "github.com/gatework/swtele"
	swtele "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless/adapter/associations"
)

type pathRequest struct {
	Source, Destination, SourceVRF, DestinationVRF string
	Selector                                       device.Selector
	Pins                                           map[string]string
}

type pathCollection struct {
	Module   string    `json:"module"`
	ID       string    `json:"collection_id"`
	Started  time.Time `json:"started_at"`
	Finished time.Time `json:"finished_at"`
}

type pathReport struct {
	Segments    []pathSegment          `json:"segments"`
	Source      string                 `json:"source"`
	Destination string                 `json:"destination"`
	Environment string                 `json:"environment"`
	Collections []pathCollection       `json:"collections"`
	Wireless    []associations.Report  `json:"wireless,omitempty"`
	SWTele      *swtele.CollectionPath `json:"swtele,omitempty"`
	Fabric      *fabric.CollectionPath `json:"fabric,omitempty"`
	Junctions   []pathJunction         `json:"junctions"`
}

type pathJunction struct {
	SourceCollection      string   `json:"source_collection_id"`
	DestinationCollection string   `json:"destination_collection_id"`
	VLAN                  int      `json:"vlan"`
	VRF                   string   `json:"vrf,omitempty"`
	Evidence              []string `json:"evidence"`

	Endpoint    string `json:"endpoint"`
	Source      string `json:"source_module"`
	Destination string `json:"destination_module"`
	Device      string `json:"device"`
	Interface   string `json:"interface"`
	Basis       string `json:"basis"`
}

func pathOperation() operator.Operation {
	props := input{}
	for _, k := range []string{"source", "destination", "src-vrf", "dst-vrf", "environment"} {
		props[k] = input{"type": "string", "minLength": 1, "maxLength": 128}
	}
	for _, k := range []string{"select", "exclude", "collection"} {
		props[k] = input{"type": "array", "items": input{"type": "string", "minLength": 1}, "maxItems": 256}
	}
	props["collection"] = input{"type": "array", "maxItems": 3, "uniqueItems": true, "items": input{"type": "string", "pattern": `^(fabric|swtele|wireless)=[^=\s]+$`}}
	return operator.Operation{ID: "netops.path", Route: []string{"netops", "path"}, Usage: "netops path SOURCE DESTINATION", Effect: "read", Description: "按固定采集解释无线接入、有线转发和 Fabric 路径", InputSchema: input{"type": "object", "properties": props, "required": []string{"source", "destination"}, "additionalProperties": false}, OutputSchema: pathResultSchema(), Invoke: networkPath}
}

func pathCommand() *cobra.Command {
	var srcVRF, dstVRF string
	var include, exclude, pins []string
	cmd := &cobra.Command{Use: "path SOURCE DESTINATION", Short: "查看从源 IP 或 MAC 到目的地址的逐段证据", Args: cobra.ExactArgs(2), GroupID: "network", RunE: func(c *cobra.Command, args []string) error {
		env, _ := c.Flags().GetString("environment")
		doc, err := networkPath(c.Context(), input{"environment": env, "source": args[0], "destination": args[1], "src-vrf": srcVRF, "dst-vrf": dstVRF, "select": include, "exclude": exclude, "collection": pins})
		if err != nil {
			return err
		}
		if machine(c) {
			return showRouted(c, doc)
		}
		report, _ := doc["result"].(pathReport)
		if err := report.render(c, doc); err != nil {
			return err
		}
		return reportedStatus(doc)
	}}
	ncli.SetResultSchema(cmd, "netops.path.v2")
	cmd.Flags().StringVar(&srcVRF, "src-vrf", "", "源路由实例")
	cmd.Flags().StringVar(&dstVRF, "dst-vrf", "", "目的路由实例")
	cmd.Flags().StringArrayVar(&include, "select", nil, "纳入设备，可重复")
	cmd.Flags().StringArrayVar(&exclude, "exclude", nil, "排除设备，可重复")
	cmd.Flags().StringArrayVar(&pins, "collection", nil, "固定 模块=采集ID，可重复；仅重放指定采集")
	return cmd
}

func endpointAddress(field, value string) (string, error) {
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), nil
	}
	if mac, err := switchdata.ParseMAC(value); err == nil && !mac.IsZero() {
		return mac.String(), nil
	}
	return "", ncli.WithIssue(fmt.Errorf("%w: 端点须为 IPv4、IPv6 或 MAC 地址", ncli.ErrUsage), field, "invalid_value")
}

func parsePath(in input) (pathRequest, error) {
	var q pathRequest
	var err error
	q.Source, err = endpointAddress("source", property(in, "source"))
	if err != nil {
		return q, err
	}
	q.Destination, err = endpointAddress("destination", property(in, "destination"))
	if err != nil {
		return q, err
	}
	q.SourceVRF, q.DestinationVRF = property(in, "src-vrf"), property(in, "dst-vrf")
	scope, err := parseDeviceScope(in)
	if err != nil {
		return q, err
	}
	q.Selector = scope.selector
	pins, err := conditions(in["collection"])
	if err != nil {
		return q, err
	}
	q.Pins = make(map[string]string)
	for _, pin := range pins {
		mod, id, ok := strings.Cut(pin, "=")
		if !ok || id == "" || strings.ContainsAny(id, "= \t\r\n") || q.Pins[mod] != "" || !slices.Contains([]string{"wireless", "swtele", "fabric"}, mod) {
			return q, ncli.WithIssue(fmt.Errorf("%w: collection 形如 模块=采集ID，每个模块只指定一次", ncli.ErrUsage), "collection", "invalid_value")
		}
		q.Pins[mod] = id
	}
	return q, nil
}

var pathDomains = []string{"wireless", "swtele", "fabric"}

// Keep one whole collection per domain, so that a path never combines unrelated
// switches from multiple runs. Compare only collections containing the scope.
func selectPathCollections(ctx context.Context, path string, q pathRequest) (map[string]pathCollection, error) {
	refs := map[string]pathCollection{}
	err := store.Read(ctx, path, func(db *sql.DB) error {
		for _, module := range pathDomains {
			id := q.Pins[module]
			if len(q.Pins) > 0 && id == "" {
				continue
			}
			ref, err := pathCollectionFor(ctx, db, module, id, q.Selector)
			if err != nil {
				return err
			}
			if ref.ID != "" {
				refs[module] = ref
			}
		}
		return nil
	})
	return refs, err
}

func pathCollectionFor(ctx context.Context, db *sql.DB, module, id string, sel device.Selector) (pathCollection, error) {
	// Fixed IDs are always handed to the domain, even when no member matches.
	// Without selectors use the covering collection index without decoding inventory.
	query := `SELECT collection_id,started_at,finished_at,NULL FROM v1_collections
        WHERE module=? AND (?='' OR collection_id=?) ORDER BY julianday(coalesce(nullif(finished_at,''),started_at)) DESC,finished_at DESC,collection_id LIMIT 1`
	if !sel.Empty() && id == "" {
		query = `SELECT c.collection_id,c.started_at,c.finished_at,coalesce(p.device_json,
            CASE WHEN NOT EXISTS (SELECT 1 FROM v1_members n JOIN v1_collections nc USING(collection_id)
                WHERE n.device_key=m.device_key AND n.collection_id<>m.collection_id AND
                julianday(coalesce(nullif(nc.finished_at,''),nc.started_at))>=julianday(coalesce(nullif(c.finished_at,''),c.started_at)))
            THEN json_object('id',d.device_id,'mgmt',d.management_address,'name',d.name,'platform',d.platform,
                'site',d.site,'role',d.role,'vendor',d.vendor,'model',d.model,'labels',json(d.labels)) END)
            FROM v1_collections c JOIN v1_members m USING(collection_id) JOIN v1_devices d USING(device_key)
            LEFT JOIN private_members p USING(collection_id,device_key)
            WHERE c.module=? AND (?='' OR c.collection_id=?) ORDER BY julianday(coalesce(nullif(c.finished_at,''),c.started_at)) DESC,c.finished_at DESC,c.collection_id,m.device_key`
	}
	rows, err := db.QueryContext(ctx, query, module, id, id)
	if err != nil {
		return pathCollection{}, fmt.Errorf("path: read collections: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		ref := pathCollection{Module: module}
		var at, end string
		var identity []byte
		if err := rows.Scan(&ref.ID, &at, &end, &identity); err != nil {
			return ref, fmt.Errorf("path: read collection: %w", err)
		}
		if !sel.Empty() && id == "" {
			if identity == nil {
				continue
			}
			var d device.Device
			if err := json.Unmarshal(identity, &d); err != nil {
				return ref, fmt.Errorf("path: decode member: %w", err)
			}
			if !sel.Match(d) {
				continue
			}
		}
		ref.Started, err = time.Parse(time.RFC3339Nano, at)
		if err == nil && end != "" {
			ref.Finished, err = time.Parse(time.RFC3339Nano, end)
		}
		if err != nil {
			return ref, fmt.Errorf("path: read collection time: %w", err)
		}
		return ref, nil
	}
	return pathCollection{}, errors.Join(rows.Err())
}

func networkPath(ctx context.Context, in input) (input, error) {
	q, err := parsePath(in)
	if err != nil {
		return nil, err
	}
	layout, name, path, err := database(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	r := pathReport{Environment: name, Source: q.Source, Destination: q.Destination, Collections: []pathCollection{}, Junctions: []pathJunction{}}
	doc := newOutcome("path")
	doc.schema = "netops.path.v2"
	refs, err := selectPathCollections(ctx, path, q)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ttl := 24 * time.Hour
	if len(refs) > 0 && len(q.Pins) == 0 {
		_, _, profile, err := layout.SuiteProfile(ctx, name, "")
		if err != nil {
			return nil, err
		}
		if profile != nil {
			ttl = profile.RuntimeTTL
		}
	}
	for _, module := range pathDomains {
		if len(q.Pins) > 0 && q.Pins[module] == "" {
			continue
		}
		ref, ok := refs[module]
		if !ok {
			if id := q.Pins[module]; id != "" {
				doc.gapAt(module+".collection_unavailable", id, "")
			} else if len(refs) == 0 {
				doc.gap(module + ".collection_unavailable")
				doc.suggest(module+".collect", name, in)
			}
			continue
		}
		if err := r.trace(ctx, path, q, ref, doc, in); err != nil {
			return nil, err
		}
	}
	r.join(q, doc)
	// A wireless association alone cannot establish a forwarding path.
	if r.SWTele == nil && r.Fabric == nil && len(r.Wireless) > 0 {
		doc.suggest("swtele.collect", name, in)
		doc.suggest("fabric.collect", name, in)
	}
	r.Segments = r.segments()
	if len(q.Pins) == 0 {
		r.checkFreshness(doc, ttl, in)
	}
	result := doc.document()
	result["result"] = r
	return result, nil
}

func (r *pathReport) trace(ctx context.Context, path string, q pathRequest, ref pathCollection, doc *taskResult, in input) error {
	r.Collections = append(r.Collections, ref)
	doc.addEvidence(ref.ID)
	var status string
	var gaps []evidence.CollectionGap
	var observations []string
	switch ref.Module {
	case "fabric":
		t, err := fabric.TraceCollection(ctx, path, ref.ID, q.Source, q.Destination, q.SourceVRF, q.DestinationVRF, q.Selector)
		if err != nil {
			return err
		}
		r.Fabric = &t
		status, gaps, observations = t.Status, t.Issues, t.Evidence
	case "swtele":
		t, err := swtele.TraceCollection(ctx, path, ref.ID, q.Source, q.Destination, q.SourceVRF, q.DestinationVRF, q.Selector)
		if err != nil {
			return err
		}
		r.SWTele = &t
		status, gaps, observations = t.Status, t.Issues, t.Evidence
	case "wireless":
		return r.associations(ctx, path, q, ref, doc, in)
	}
	if status == "findings" {
		doc.status = status
	}
	if status != "ok" && status != "findings" && len(gaps) == 0 {
		gaps = []evidence.CollectionGap{{Code: "path_unverified"}}
	}
	for _, gap := range gaps {
		doc.gapAt(ref.Module+"."+gap.Code, ref.ID, gap.DeviceKey)
		doc.suggest(ref.Module+".collect", r.Environment, in)
	}
	doc.evidence = append(doc.evidence, observations...)
	return nil
}
