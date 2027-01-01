package suite

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

const diagnosisSchema = "netops.diagnose.v2"

var symptoms = []string{"auto", "slow", "connect", "disconnect", "roam", "address", "unreachable"}

func (req DiagnoseRequest) source() (string, error) {
	if req.Symptom != "" && !slices.Contains(symptoms, req.Symptom) {
		return "", ncli.WithIssue(fmt.Errorf("%w: 请用 --symptom 选择 %s", ncli.ErrUsage, strings.Join(symptoms, "、")), "symptom", "invalid_value")
	}
	if req.Symptom == "unreachable" && req.To == "" {
		return "", ncli.WithIssue(fmt.Errorf("%w: 目标不可达需要 --to 指定目的 IP 或 MAC", ncli.ErrUsage), "to", "required")
	}
	if (req.Target == "") == (req.Account == "") {
		return "", ncli.WithIssue(fmt.Errorf("%w: 请指定一个 IP、MAC 或通过 --account 指定无线账号", ncli.ErrUsage), "target", "constraint")
	}
	if req.Account == "" {
		return endpointAddress("target", req.Target)
	}
	if !utf8.ValidString(req.Account) || utf8.RuneCountInString(req.Account) > 128 ||
		strings.TrimSpace(req.Account) != req.Account || strings.ContainsFunc(req.Account, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", ncli.WithIssue(fmt.Errorf("%w: 请输入完整无线账号，长度不超过 128 个字符", ncli.ErrUsage), "account", "invalid_value")
	}
	// Never place the account in a path request, report or suggested command.
	return "", nil
}

func newDiagnosis(req DiagnoseRequest, environment, target, to string) Diagnosis {
	symptom := cmp.Or(req.Symptom, "auto")
	if symptom == "auto" && to != "" {
		symptom = "unreachable"
	}
	return Diagnosis{
		Target: target, To: to, Environment: environment, Status: "ok", Symptom: symptom,
		byAccount:   req.Account != "",
		Collections: []pathCollection{}, Steps: []DiagnosticStep{}, Gaps: []string{}, Evidence: []string{},
		Facts: []DiagnosticClaim{}, Exclusions: []DiagnosticClaim{}, Hypotheses: []DiagnosticClaim{}, NextSteps: []string{},
		Impact: DiagnosticImpact{Scope: "unverified", Detail: "尚未核实唯一终端，影响范围待确认。", Evidence: []string{}},
	}
}

// The account and subsequent station check must see the same source scope.
// A destination in another region cannot supply the source identity.
func sourceSelector(q pathRequest) device.Selector {
	return q.endpointSelector(0)
}

func (d *Diagnosis) resolveAccount(ctx context.Context, path string, q *pathRequest, ref pathCollection, account string, timing diagnosisTiming) error {
	if ref.ID == "" || timing.issue("wireless", ref.Finished) != "" {
		d.gap("wireless.incomplete_account_scope")
		return nil
	}
	match, err := ac.ResolveStationAccount(ctx, ac.AssociationRequest{
		DBPath: path, CollectionID: ref.ID, Subject: account, Selector: sourceSelector(*q), Scope: q.controllers[0],
	})
	if err != nil {
		return err
	}
	d.noteCoverage(match.Coverage)
	if match.Reason != "" {
		d.gap("wireless." + match.Reason)
		if match.Reason == "ambiguous_account" && d.uncertainControllers() {
			d.gap("wireless.incomplete_account_scope")
		}
		return nil
	}
	if reason := timing.issue("wireless", match.FirstObservedAt); reason != "" {
		d.gap("wireless." + reason)
		d.gap("wireless.incomplete_account_scope")
		return nil
	}
	mac, err := wireless.ParseMAC(match.MAC)
	if err != nil || mac.IsZero() || !mac.Unicast() || len(match.Evidence) == 0 {
		return operator.ErrResult
	}
	q.Source = mac.String()
	d.Target = q.Source
	for _, id := range match.Evidence {
		d.addRef(id)
	}
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "wireless.account_resolved", Detail: "所选无线观测中账号只对应一个终端 MAC。", Evidence: match.Evidence})
	return nil
}

// Bridge the explicit environment-wide policy grant to the path evaluator.
// Only this optional lookup sees the filter, never the main diagnosis.
func policyScope(ctx context.Context) context.Context {
	allowed := operator.DiagnosisAccessFromContext(ctx).PolicySnapshot
	return (operator.Operation{}).WithDeviceAuthorization(ctx, func(module string, _ device.Device) bool {
		return allowed && module == "firemon"
	})
}

func (d *Diagnosis) wirelessTicket() bool {
	return d.byAccount || d.Symptom != "" && d.Symptom != "auto" || slices.ContainsFunc(d.Steps, func(step DiagnosticStep) bool {
		return step.Module == "wireless" && step.Kind == "association" && step.Code == "station"
	})
}
