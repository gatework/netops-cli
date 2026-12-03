package suite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/bam-cli/registration"
	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/swtele"
)

type locationQuery struct {
	target, collection string
	cutoff             time.Time
	doc                *taskResult
	macs               []string
	located            bool
	staleModules       map[string]bool
}

func locate(ctx context.Context, in input) (input, error) {
	doc, err := pagedOutcome("locate", in)
	if err != nil {
		return nil, err
	}
	q := locationQuery{target: property(in, "target"), collection: property(in, "collection"), doc: doc, staleModules: map[string]bool{}}
	q.target, err = endpointAddress(q.target)
	if err != nil {
		return nil, err
	}
	layout, name, path, err := database(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	if q.collection == "" {
		ttl := 24 * time.Hour
		_, _, profile, err := layout.SuiteProfile(ctx, name, "")
		if err != nil {
			return nil, err
		}
		if profile != nil {
			ttl = profile.RuntimeTTL
		}
		q.cutoff = time.Now().Add(-ttl)
	}
	err = store.Read(ctx, path, func(db *sql.DB) error { return q.read(ctx, db) })
	if errors.Is(err, fs.ErrNotExist) {
		q.doc.gap("environment_missing")
		return q.doc.document(), nil
	}
	if err != nil {
		return nil, err
	}
	if !q.located {
		q.doc.gap("no_published_location")
	}
	if len(q.staleModules) != 0 {
		q.doc.gap("stale_evidence")
		for _, module := range slices.Sorted(maps.Keys(q.staleModules)) {
			if module == "wireless" || module == "fabric" || module == "swtele" {
				q.doc.suggest(module+".collect", name, in)
			}
		}
	}
	return q.doc.document(), nil
}

func (q *locationQuery) read(ctx context.Context, db *sql.DB) error {
	if q.collection == "" {
		if err := q.registrations(ctx, db); err != nil {
			return err
		}
	}
	var history bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='v1_swtele_addresses')").Scan(&history); err != nil {
		return fmt.Errorf("locate: inspect address history: %w", err)
	}
	lookup := func(subject string) error {
		if err := q.locations(ctx, db, subject); err != nil {
			return err
		}
		if history {
			return q.addresses(ctx, db, subject)
		}
		return nil
	}
	if err := lookup(q.target); err != nil {
		return err
	}
	slices.Sort(q.macs)
	for _, mac := range slices.Compact(q.macs) {
		if mac != q.target {
			if err := lookup(mac); err != nil {
				return err
			}
		}
	}
	return nil
}

func (q *locationQuery) add(row input, ref string, at time.Time) bool {
	stale := !q.cutoff.IsZero() && at.Before(q.cutoff)
	if stale {
		q.staleModules[property(row, "module")] = true
	}
	row["stale"] = stale
	q.doc.addRow(row, ref, property(row, "observation_id"))
	return !stale
}

func (q *locationQuery) registrations(ctx context.Context, db *sql.DB) error {
	lookups, err := registration.Query(ctx, db, q.target)
	if errors.Is(err, registration.ErrNoEvidence) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, l := range lookups {
		fresh := q.add(input{"module": "bam", "subject": q.target, "kind": "registration", "observed_at": l.ObservedAt, "lookup_id": l.ID, "server": l.Server, "configuration_id": l.ConfigurationID, "network_cidr": l.Network, "addresses": l.Addresses}, l.ID, l.ObservedAt)
		if fresh {
			for _, a := range l.Addresses {
				q.rememberMAC(a.MAC)
			}
		}
	}
	return nil
}

func (q *locationQuery) rememberMAC(text string) {
	if mac, err := swtele.ParseMAC(text); err == nil && !mac.IsZero() {
		q.macs = append(q.macs, mac.String())
	}
}

func (q *locationQuery) locations(ctx context.Context, db *sql.DB, subject string) error {
	rows, err := db.QueryContext(ctx, currentMembers+`SELECT r.module,l.collection_id,l.kind,l.location,l.observed_at,coalesce(l.observation_id,''),r.device_key,d.view,d.site
 FROM ranked r JOIN v1_locations l USING(collection_id,device_key) JOIN v1_devices d USING(device_key) WHERE r.rank=1 AND l.subject=?2 COLLATE NOCASE ORDER BY l.observed_at DESC,r.module,l.location,r.device_key,l.kind,l.observation_id`, q.collection, subject)
	if err != nil {
		return fmt.Errorf("locate: read observations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var module, id, key, kind, location, at, obs, view, site string
		if err := rows.Scan(&module, &id, &kind, &location, &at, &obs, &key, &view, &site); err != nil {
			return fmt.Errorf("locate: decode observation: %w", err)
		}
		q.located = true
		t, _ := time.Parse(time.RFC3339Nano, at)
		fresh := q.add(input{"module": module, "collection_id": id, "device_key": key, "view": view, "site": site, "subject": subject, "kind": kind, "location": location, "observed_at": at, "observation_id": obs}, id, t)
		if subject == q.target && fresh {
			q.rememberMAC(location)
		}
	}
	return errors.Join(rows.Err())
}

func (q *locationQuery) addresses(ctx context.Context, db *sql.DB, subject string) error {
	field := "mac"
	if _, err := netip.ParseAddr(subject); err == nil {
		field = "ip"
	}
	rows, err := db.QueryContext(ctx, currentMembers+`SELECT a.collection_id,a.device_key,a.dimension,a.coverage,a.sampled,coalesce(a.ip,''),coalesce(a.mac,''),coalesce(a.port,''),coalesce(a.vlan,0),coalesce(a.vrf,''),coalesce(a.remote,''),coalesce(a.incomplete,0)
 FROM v1_swtele_addresses a JOIN ranked r USING(collection_id,device_key) WHERE r.rank=1 AND a.`+field+`=?2 ORDER BY a.sampled DESC,a.device_key,a.port,a.dimension,a.ip,a.mac,a.vlan,a.vrf,a.remote,a.incomplete`, q.collection, subject)
	if err != nil {
		return fmt.Errorf("locate: read historical addresses: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, key, dimension, coverage, ip, mac, port, vrf, remote string
		var sampled sql.NullInt64
		var vlan int
		var incomplete bool
		if err := rows.Scan(&id, &key, &dimension, &coverage, &sampled, &ip, &mac, &port, &vlan, &vrf, &remote, &incomplete); err != nil {
			return fmt.Errorf("locate: decode address: %w", err)
		}
		var at time.Time
		if sampled.Valid {
			at = time.Unix(0, sampled.Int64).UTC()
		}
		where := port
		if dimension == "arp" {
			where = mac
		}
		if where != "" && !incomplete {
			q.located = true
		}
		fresh := q.add(input{"module": "swtele", "collection_id": id, "device_key": key, "subject": subject, "kind": dimension, "location": where, "ip": ip, "mac": mac, "port": port, "vlan": vlan, "vrf": vrf, "remote": remote, "observed_at": at, "coverage": coverage, "incomplete": incomplete}, id, at)
		if subject == q.target && fresh && !incomplete {
			q.rememberMAC(mac)
		}
	}
	return errors.Join(rows.Err())
}
