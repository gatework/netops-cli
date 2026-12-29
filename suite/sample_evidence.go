package suite

import (
	"context"
	"database/sql"
	"time"

	"github.com/gatework/netops/v2/evidence"
	store "github.com/gatework/netops/v2/store/environment"
)

// A publication can contain failed devices or reuse older dimensions. Only
// count a round when every requested pair has a fresh, complete observation.
func (p samplePlan) fresh(ctx context.Context, id string, started time.Time) bool {
	_, _, path, _, err := databaseProfile(ctx, p.Environment)
	if err != nil {
		return false
	}
	ctx = store.WithPrivateEnvironment(ctx, p.Environment)
	return store.Read(ctx, path, func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT v.device_key,v.dimension,v.observed_at
 FROM v1_coverage v JOIN v1_collections c USING(collection_id)
 JOIN v1_members m USING(collection_id,device_key)
 WHERE c.module=? AND c.collection_id=? AND m.source='collected' AND m.failure=''
 AND (SELECT count(*) FROM v1_members WHERE collection_id=c.collection_id)=?
 AND v.status='complete' AND v.source='collected'`, p.Module, id, len(p.targets))
		if err != nil {
			return err
		}
		defer rows.Close()
		want := map[[2]string]bool{}
		for _, d := range p.targets {
			for _, dim := range p.Dimensions {
				want[[2]string{identity(d), dim}] = true
			}
		}
		now := time.Now()
		for rows.Next() {
			var device, dimension, stamp string
			if err := rows.Scan(&device, &dimension, &stamp); err != nil {
				return err
			}
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil || at.Before(started) || at.After(now) {
				return evidence.ErrInvalid
			}
			delete(want, [2]string{device, dimension})
		}
		if len(want) > 0 {
			return evidence.ErrInvalid
		}
		return rows.Err()
	}) == nil
}
