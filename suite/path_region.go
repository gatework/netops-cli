package suite

import (
	"context"
	"database/sql"

	"github.com/gatework/netops/v2/device"
	store "github.com/gatework/netops/v2/store/environment"
)

func (q *pathRequest) sites() []string {
	src, dst := q.SrcScope.Region, q.DstScope.Region
	switch {
	case src == "" && dst == "":
		return nil
	case src == "":
		return []string{dst}
	case dst == "" || src == dst:
		return []string{src}
	default:
		return []string{src, dst}
	}
}

// Site selection is orthogonal to the user's device selector. A textual
// "site=x" appended to --select would widen existing clauses.
func (q *pathRequest) regionalSelector() device.Selector {
	if sites := q.sites(); len(sites) > 0 {
		return q.Selector.WithSites(sites...)
	}
	return q.Selector
}

func (q *pathRequest) selectRun(ctx context.Context, db *sql.DB, module, id string) (pathCollection, error) {
	sites := q.sites()
	if len(sites) == 0 {
		return store.SelectRun(ctx, db, module, id, q.Selector)
	}
	// The origin's controller or baseline does not need a member at a
	// destination wired site. Both forwarding domains must cover both ends.
	if module == "wireless" || module == "baseline" {
		sites = sites[:1]
	}
	return store.SelectSiteRun(ctx, db, module, id, sites, func(d device.Device) bool {
		return q.Selector.Match(d) && authorizedDevice(ctx, module, d)
	})
}

// For a two-site run a management address and a device key can survive a
// site move. Verify the historical site before attributing the wired edge.
func (r *pathReport) joinScoped(ctx context.Context, path string, q pathRequest, doc *taskResult) error {
	r.join(q, doc)
	if len(q.sites()) < 2 || len(r.Junctions) == 0 {
		return nil
	}
	var verified []pathJunction
	err := store.Read(ctx, path, func(db *sql.DB) error {
		for _, edge := range r.Junctions {
			site := q.SrcScope.Region
			if edge.Endpoint == q.Destination {
				site = q.DstScope.Region
			}
			member, ok := r.switchMember(edge.Device)
			if !ok {
				doc.gap("swtele.region_attachment_unverified")
				continue
			}
			receipt, err := store.ReadReceipt(ctx, db, r.SWTele.CollectionID, member.DeviceKey)
			if err != nil {
				return err
			}
			if receipt.Device.Site != site || !authorizedDevice(ctx, "swtele", receipt.Device) {
				doc.gap("swtele.region_attachment_unverified")
				continue
			}
			verified = append(verified, edge)
		}
		return nil
	})
	if err != nil {
		return err
	}
	r.Junctions = append(r.Junctions[:0], verified...)
	return nil
}
