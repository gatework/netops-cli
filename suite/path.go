package suite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	domain "github.com/gatework/fabric"
	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	switchdata "github.com/gatework/swtele"
	swtele "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
)

type pathRequest struct {
	controllers                                    [2]wireless.ClientScope
	policy                                         policyQuery
	SrcScope, DstScope                             FabricScope
	boundaries                                     store.Boundaries
	Source, Destination, SourceVRF, DestinationVRF string
	Selector                                       device.Selector
	Pins                                           map[string]string
}

type pathCollection = store.Run

type pathReport struct {
	// One private, independently verified association proof per endpoint.
	verifiedWireless []bool

	Diagnosis   *pathDiagnosis               `json:"diagnosis,omitempty"`
	Segments    []pathSegment                `json:"segments"`
	Source      string                       `json:"source"`
	Destination string                       `json:"destination"`
	Environment string                       `json:"environment"`
	Collections []pathCollection             `json:"collections"`
	Wireless    []wireless.AssociationReport `json:"wireless,omitempty"`
	SWTele      *swtele.CollectionPath       `json:"swtele,omitempty"`
	Fabric      *fabric.CollectionPath       `json:"fabric,omitempty"`
	Impact      []pathImpact                 `json:"impact,omitempty"`
	Junctions   []pathJunction               `json:"junctions"`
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
	props := input{"environment": environmentInput()}
	scopeSchema(props)
	props["policy-snapshot"] = input{"type": "string", "pattern": "^[a-f0-9]{64}$", "description": "可选的固定物理防火墙配置快照。须与 service 一起提供，按源到目的 IPv4 单独离线核对"}
	props["service"] = input{"type": "string", "pattern": "^(tcp|udp)/[1-9][0-9]{0,4}$", "description": "配合 policy-snapshot 指定单个目的服务，如 tcp/443"}
	for _, k := range []string{"source", "destination", "src-vrf", "dst-vrf"} {
		props[k] = input{"type": "string", "minLength": 1, "maxLength": 128}
	}
	for _, k := range []string{"select", "exclude", "collection"} {
		props[k] = input{"type": "array", "minItems": 1, "items": input{"type": "string", "minLength": 1}, "maxItems": 256}
	}
	props["collection"] = input{"type": "array", "minItems": 1, "maxItems": 3, "uniqueItems": true, "items": input{"type": "string", "pattern": `^(fabric|swtele|wireless)=[^=\s]+$`}}
	return operator.Operation{ID: "netops.path", Route: []string{"netops", "path"}, Usage: "netops path SOURCE DESTINATION", Effect: "read", Description: "按所选采集解释无线接入、有线转发和 Fabric 路径，列出业务影响线索及待核项", InputSchema: input{"type": "object", "properties": props, "required": []string{"source", "destination"}, "additionalProperties": false}, OutputSchema: pathResultSchema(), Invoke: networkPath}
}

func pathCommand() *cobra.Command {
	var srcVRF, dstVRF, policy, service string
	var src, dst FabricScope
	var include, exclude, pins []string
	cmd := &cobra.Command{Use: "path SOURCE DESTINATION", Short: "查看从源 IP 或 MAC 到目的地址的逐段证据", Args: cobra.ExactArgs(2), GroupID: "network", RunE: func(c *cobra.Command, args []string) error {
		env, _ := c.Flags().GetString("environment")
		if err := validateQueryFlags(c); err != nil {
			return err
		}
		in := input{"environment": env, "source": args[0], "destination": args[1]}
		for key, value := range (input{"src-vrf": srcVRF, "dst-vrf": dstVRF, "select": include, "exclude": exclude, "collection": pins}) {
			if c.Flags().Changed(key) {
				in[key] = value
			}
		}
		if policy != "" || service != "" {
			in["policy-snapshot"], in["service"] = policy, service
		}
		src.add(in, "src")
		dst.add(in, "dst")
		doc, err := networkPath(c.Context(), in)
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
	ncli.SetResultSchema(cmd, "netops.path.v3")
	cmd.Flags().StringVar(&policy, "policy-snapshot", "", "选定 Firemon 物理配置快照摘要，配合 --service 严格离线复核")
	cmd.Flags().StringVar(&service, "service", "", "从源到目的 IPv4 的单项服务，如 tcp/443，需指定 --policy-snapshot")
	src.bind(cmd, "src")
	dst.bind(cmd, "dst")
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
	if err := validateQueryScope(in); err != nil {
		return pathRequest{}, err
	}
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
	if err := q.SrcScope.decode(in, "src"); err != nil {
		return q, err
	}
	if err := q.DstScope.decode(in, "dst"); err != nil {
		return q, err
	}
	scope, err := parseDeviceScope(in)
	if err != nil {
		return q, err
	}
	q.Selector = scope.selector
	if err := q.parsePolicy(in); err != nil {
		return q, err
	}
	pins, err := conditions(in["collection"])
	if err != nil {
		return q, err
	}
	q.Pins, err = collectionPins(pins, pathDomains)
	return q, err
}

func collectionPins(pins, allowed []string) (map[string]string, error) {
	out := make(map[string]string, len(pins))
	for _, pin := range pins {
		mod, id, ok := strings.Cut(pin, "=")
		if !ok || id == "" || strings.ContainsAny(id, "= \t\r\n") || out[mod] != "" || !slices.Contains(allowed, mod) {
			return nil, ncli.WithIssue(fmt.Errorf("%w: collection 形如 模块=采集ID，每个模块只指定一次，可选模块 %s", ncli.ErrUsage, strings.Join(allowed, ", ")), "collection", "invalid_value")
		}
		out[mod] = id
	}
	return out, nil
}

var pathDomains = []string{"wireless", "swtele", "fabric"}

// Keep one whole collection per domain, so that a path never combines unrelated
// switches from multiple runs. Compare only collections containing the scope.
func selectPathCollections(ctx context.Context, path string, q pathRequest) (map[string]pathCollection, error) {
	return selectCollections(ctx, path, q, pathDomains)
}

func selectCollections(ctx context.Context, path string, q pathRequest, domains []string) (map[string]pathCollection, error) {
	return selectByDomain(ctx, path, domains, func(string) pathRequest { return q })
}

func selectByDomain(ctx context.Context, path string, domains []string, request func(string) pathRequest) (map[string]pathCollection, error) {
	refs := map[string]pathCollection{}
	err := store.Read(ctx, path, func(db *sql.DB) error {
		for _, module := range domains {
			q := request(module)
			id := q.Pins[module]
			if len(q.Pins) > 0 && id == "" {
				continue
			}
			ref, err := q.selectRun(ctx, db, module, id)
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

func networkPath(ctx context.Context, in input) (input, error) {
	q, err := parsePath(in)
	if err != nil {
		return nil, err
	}
	if q.policy.snapshot != "" && !optionalPathSource(ctx, "firemon") {
		return nil, operator.ErrDenied
	}
	layout, name, path, profile, err := databaseProfile(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	if q.policy.snapshot != "" {
		q.policy.profile = profile
		if profile == nil {
			storage, err := layout.StorageProfile(name)
			if err != nil {
				return nil, err
			}
			q.policy.profile = &storage
		}
	}
	ctx = store.WithPrivateEnvironment(ctx, name)
	r := pathReport{Environment: name, Source: q.Source, Destination: q.Destination, Collections: []pathCollection{}, Junctions: []pathJunction{}}
	doc := newOutcome("path")
	doc.schema = "netops.path.v3"
	refs, err := selectPathCollections(ctx, path, q)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ttl := bootstrap.DefaultFastTTL
	if profile != nil {
		ttl = profile.RuntimeTTL
		if profile.Paths.Dir != "" {
			ttl = profile.FastAge()
		}
	}
	if _, ok := refs["wireless"]; ok && len(q.Pins) == 0 {
		q.bindControllerScopes(ctx, profile, newDiagnosisTiming(profile, false))
	}
	if _, ok := refs["fabric"]; ok && len(q.Pins) == 0 {
		q.boundaries, err = fabricBoundaries(ctx, layout, name)
		if err != nil {
			return nil, err
		}
	}
	if err := r.traceSelected(ctx, path, q, refs, doc, in); err != nil {
		return nil, err
	}
	if err := r.joinScoped(ctx, path, q, doc); err != nil {
		return nil, err
	}
	// A wireless association alone cannot establish a forwarding path.
	if r.SWTele == nil && r.Fabric == nil && len(r.Wireless) > 0 {
		doc.suggest("swtele.collect", name, in)
		doc.suggest("fabric.collect", name, in)
	}
	if isAssistant(ctx) {
		r.projectWireless()
	}
	r.Segments = r.segments()
	if len(q.Pins) == 0 {
		r.checkFreshness(doc, ttl, in)
	}
	if err := r.assessImpact(ctx, path, q, doc, ttl); err != nil {
		return nil, err
	}
	result := doc.document()
	result["result"] = r
	return result, nil
}

func (r *pathReport) traceSelected(ctx context.Context, path string, q pathRequest, refs map[string]pathCollection, doc *taskResult, in input) error {
	for _, module := range pathDomains {
		if len(q.Pins) > 0 && q.Pins[module] == "" {
			continue
		}
		ref, ok := refs[module]
		if !ok {
			if id := q.Pins[module]; id != "" {
				doc.gapAt(module+".collection_unavailable", id, "")
			} else if len(q.sites()) > 0 && (module == "fabric" || module == "swtele") {
				doc.gap(module + ".region_collection_unavailable")
			} else if len(refs) == 0 && len(q.sites()) == 0 {
				doc.gap(module + ".collection_unavailable")
				doc.suggest(module+".collect", r.Environment, in)
			}
			continue
		}
		if err := r.trace(ctx, path, q, ref, doc, in); err != nil {
			return err
		}
	}
	return nil
}

func (r *pathReport) trace(ctx context.Context, path string, q pathRequest, ref pathCollection, doc *taskResult, in input) error {
	r.Collections = append(r.Collections, ref)
	doc.addEvidence(ref.ID)
	var status string
	var gaps []evidence.CollectionGap
	var observations []string
	switch ref.Module {
	case "fabric":
		t, err := fabric.TraceCollection(ctx, fabric.TraceCollectionRequest{
			DBPath: path, CollectionID: ref.ID, Selector: q.regionalSelector(),
			Source: q.Source, Destination: q.Destination,
			SrcVRF: q.SourceVRF, DstVRF: q.DestinationVRF,
			SrcRegion: q.SrcScope.Region, DstRegion: q.DstScope.Region,
			SrcVLAN: domain.VLAN(q.SrcScope.VLAN), DstVLAN: domain.VLAN(q.DstScope.VLAN),
			SrcVNI: domain.VNI(q.SrcScope.VNI), DstVNI: domain.VNI(q.DstScope.VNI),
		})
		if err != nil {
			return err
		}
		// Discard the entire derived trace before joining any side of a
		// path to evidence invalidated by a pending or completed write.
		blocked := false
		for _, m := range t.Members {
			if reason := q.boundaries.Reason(m.DeviceKey, m.FirstObservedAt); reason != "" {
				doc.gapAt("fabric."+reason, ref.ID, m.DeviceKey)
				blocked = true
			}
		}
		if blocked {
			return nil
		}
		r.Fabric = &t
		status, gaps, observations = t.Status, t.Issues, t.Evidence
	case "swtele":
		t, err := swtele.TraceCollection(ctx, swtele.TraceCollectionRequest{
			DBPath: path, CollectionID: ref.ID, Selector: q.regionalSelector(),
			Source: q.Source, Destination: q.Destination,
			SrcVRF: q.SourceVRF, DstVRF: q.DestinationVRF,
		})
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
