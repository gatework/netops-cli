package suite

import (
	"context"
	"database/sql"
	"slices"

	"github.com/gatework/bam-cli/registration"
	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

func (d *Diagnosis) validStationTime(timing diagnosisTiming) bool {
	if !d.usable("wireless") {
		return false
	}
	return slices.ContainsFunc(d.Steps, func(s DiagnosticStep) bool {
		return s.Module == "wireless" && s.Code == "station" && s.Basis == "observed" && timing.issue(s.Module, s.ObservedAt) == ""
	})
}

// Only current, unsliced, uniquely associated observations can be compared
// with a registration. The registration domain has no controller selector.
// Never expose a BAM name or the MAC of another owner.
func (d *Diagnosis) registration(ctx context.Context, path string, q pathRequest, station ac.StationDiagnosis, timing diagnosisTiming) {
	if d.Symptom != "address" && d.Symptom != "unreachable" {
		return
	}
	if !operator.DiagnosisAccessFromContext(ctx).AddressRegistration || !q.regionalSelector().Empty() ||
		q.SourceVRF != "" || q.SrcScope != (FabricScope{}) || len(q.Pins) != 0 {
		d.gap("bam.registration_unverified")
		return
	}
	if !station.AssociationVerified || len(station.Associations.Candidates) != 1 || !d.validStationTime(timing) {
		d.gap("bam.registration_unverified")
		return
	}
	candidate := station.Associations.Candidates[0]
	if len(candidate.Stations) != 1 {
		d.gap("bam.registration_unverified")
		return
	}
	st := candidate.Stations[0]
	ip := wireless.AssociationAddress(st.IPv4, 32)
	if !ip.IsValid() || ip.IsLinkLocalUnicast() {
		d.gap("bam.address_unverified")
		return
	}
	// A MAC lookup alone does not establish exclusive use of its IP.
	if q.Source != ip.String() {
		lookup, err := ac.DiagnoseStation(ctx, ac.AssociationRequest{DBPath: path, CollectionID: station.Associations.CollectionID, Subject: ip.String(), Scope: q.controllers[0]})
		if err != nil || !sameStation(lookup, candidate) {
			d.gap("bam.address_unverified")
			return
		}
	}
	var rows []registration.Lookup
	err := store.Read(ctx, path, func(db *sql.DB) error {
		var err error
		rows, err = registration.Query(ctx, db, ip.String())
		return err
	})
	if err != nil || len(rows) != 1 || len(rows[0].Addresses) != 1 || rows[0].ID == "" {
		d.gap("bam.registration_unverified")
		return
	}
	record, address := rows[0], rows[0].Addresses[0]
	if timing.issue("bam", record.ObservedAt) != "" || !contemporaneous(record.ObservedAt, candidate.ObservedAt) {
		d.gap("bam.time_unverified")
		return
	}
	mac, err := wireless.ParseMAC(address.MAC)
	if err != nil || mac.IsZero() || !mac.Unicast() || address.Address != ip.String() {
		d.gap("bam.registration_unverified")
		return
	}
	if mac != st.MAC {
		d.gap("bam.registration_mismatch")
		return
	}
	d.Steps = append(d.Steps, DiagnosticStep{Module: "bam", Kind: "address_registration", Collection: record.ID, Code: "ip_mac_match", Basis: "observed",
		ObservedAt: record.ObservedAt, Evidence: []string{candidate.ObservationID, record.ID}})
}

func sameStation(result ac.StationDiagnosis, candidate wireless.AssociationCandidate) bool {
	if !result.AssociationVerified || len(result.Associations.Candidates) != 1 || !completeControllers(result.Associations) {
		return false
	}
	other := result.Associations.Candidates[0]
	return other.DeviceKey == candidate.DeviceKey && other.ObservationID == candidate.ObservationID &&
		len(other.Stations) == 1 && other.Stations[0].MAC == candidate.Stations[0].MAC
}

// A requested policy decision is a statement about the selected snapshot,
// independently of whether the path can be established.
func (d *Diagnosis) pathClaims(ctx context.Context, q pathRequest, report *pathReport, doc *taskResult) {
	if q.policy.snapshot != "" {
		policy := report.policyImpact(policyScope(ctx), q, doc.generated)
		switch policy.Decision {
		case "allow", "deny":
			doc.addEvidence(q.policy.snapshot)
			claim := DiagnosticClaim{Code: "firemon.snapshot_" + policy.Decision, Detail: policy.Detail, Evidence: policy.Evidence}
			d.Facts = append(d.Facts, claim)
			if policy.Decision == "deny" {
				doc.status = "findings"
				doc.gap("firemon.snapshot_denied")
				d.Hypotheses = append(d.Hypotheses, DiagnosticClaim{Code: claim.Code, Detail: "若流量经过这台防火墙且版本仍生效，策略可能阻断目标服务。", Evidence: policy.Evidence})
			} else {
				d.Exclusions = append(d.Exclusions, DiagnosticClaim{Code: "firemon.snapshot_deny", Detail: "仅排除所选策略快照对该方向和服务的拒绝。", Evidence: policy.Evidence})
			}
		default:
			doc.gap("firemon.snapshot_unconfirmed")
		}
	}
	d.pathBreak(report, doc)
}

// Avoid attaching an unrelated overlay failure to a wireless ticket. Require
// both joins, on the same physical access port and VLAN, for the source.
func (d *Diagnosis) pathBreak(report *pathReport, doc *taskResult) {
	if report.Fabric == nil || report.Fabric.Trace.Break == nil || report.Fabric.Trace.Break.Verdict != fabric.PathVerdictFail ||
		report.ambiguousPath() || len(report.Fabric.Evidence) == 0 || slices.ContainsFunc(doc.issues, blocksAttachment) {
		return
	}
	edge, ok := report.attachment(d.Target)
	member, unique := report.fabricMember(report.Fabric.Trace.From.Switch)
	if !ok || !unique {
		return
	}
	for _, junction := range report.Junctions {
		if junction.Source != "wireless" || junction.Endpoint != d.Target || junction.Device != edge.Device ||
			junction.Interface != edge.Interface || junction.VLAN != edge.VLAN {
			continue
		}
		refs := slices.Concat(junction.Evidence, edge.Evidence, report.Fabric.Evidence)
		d.Steps = append(d.Steps, DiagnosticStep{Module: "fabric", Kind: "forwarding", Code: "forwarding_break", Basis: "inferred",
			Collection: report.Fabric.CollectionID, Evidence: refs, ObservedAt: member.ObservedAt})
		return
	}
}
