package suite

import (
	"github.com/gatework/netops/v2/evidence"
	store "github.com/gatework/netops/v2/store/environment"
)

// The read-only v1 contract is closed to unknown fields. Keep its wire
// representation independent of new maintenance receipts and measurements.
type historyStatusV1 struct {
	Environment  string               `json:"environment"`
	Policy       store.Retention      `json:"policy"`
	PolicySource historySources       `json:"policy_source"`
	Summary      statusSummaryV1      `json:"summary"`
	Action       string               `json:"action"`
	Backup       *store.ExportReceipt `json:"backup,omitempty"`
}

type statusSummaryV1 struct {
	Capacity    *statusCapacityV1 `json:"capacity,omitempty"`
	Collections int               `json:"collections"`
	Held        int               `json:"held"`
	Candidates  int               `json:"candidates"`
	Reclaimable int64             `json:"reclaimable_body_bytes"`
	Digest      evidence.Digest   `json:"digest"`
	Removed     int               `json:"removed"`
}

type statusCapacityV1 struct {
	DatabaseBytes     int64            `json:"database_bytes"`
	WALBytes          int64            `json:"wal_bytes"`
	BackupBytes       int64            `json:"managed_backup_bytes"`
	UsedBytes         int64            `json:"used_page_bytes"`
	ReusableBytes     int64            `json:"reusable_page_bytes"`
	BodyBytes         int64            `json:"body_bytes"`
	DeduplicatedBytes int64            `json:"deduplicated_bytes"`
	ModuleBytes       map[string]int64 `json:"module_logical_bytes"`
	Versions          int              `json:"visible_config_versions"`
	ExtraRuns         int              `json:"extra_config_collections"`
	ExtraBytes        int64            `json:"extra_config_logical_bytes"`
	Reasons           map[string]int   `json:"extra_config_reasons"`
	LastPrune         string           `json:"last_prune,omitempty"`
	LastRemoved       int              `json:"last_removed"`
	Growth            int64            `json:"used_bytes_since_prune,omitempty"`
}

func (o historyResult) statusV1() historyStatusV1 {
	s := o.Summary
	out := historyStatusV1{
		Environment: o.Environment, Policy: o.Policy, PolicySource: o.PolicySource,
		Action: o.Action, Backup: o.Backup,
		Summary: statusSummaryV1{
			Collections: s.Collections, Held: s.Held, Candidates: s.Candidates,
			Reclaimable: s.Reclaimable, Digest: s.Digest, Removed: s.Removed,
		},
	}
	if c := s.Capacity; c != nil {
		out.Summary.Capacity = &statusCapacityV1{
			DatabaseBytes: c.DatabaseBytes, WALBytes: c.WALBytes, BackupBytes: c.BackupBytes,
			UsedBytes: c.UsedBytes, ReusableBytes: c.ReusableBytes, BodyBytes: c.BodyBytes,
			DeduplicatedBytes: c.DeduplicatedBytes, ModuleBytes: c.ModuleBytes, Versions: c.Versions,
			ExtraRuns: c.ExtraRuns, ExtraBytes: c.ExtraBytes, Reasons: c.Reasons,
			LastPrune: c.LastPrune, LastRemoved: c.LastRemoved, Growth: c.Growth,
		}
	}
	return out
}
