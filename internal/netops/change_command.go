package netops

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
)

// changeAction selects one lifecycle stage. Planning consumes domain inputs;
// all later stages use the target identities and operations in the saved plan.
type changeAction struct {
	plan    bool
	kind    string
	show    string
	apply   string
	verify  string
	confirm string
	keys    []string
}

func (r Runtime) changeCommand(base *options) *cobra.Command {
	var a changeAction
	o := *base
	cmd := &cobra.Command{
		Use: "change", Short: "规划、审阅、执行及复核设备变更",
		Long: "用 --plan 生成独立保存、脚本下发或拓扑描述计划，--show 审阅计划及执行记录，--apply 执行已经确认的计划，--verify 只读复核指定的执行。",
		Example: "  netops change --plan --kind save --snapshot SNAPSHOT_ID\n  netops change --plan --kind deploy --script ntp.txt\n" +
			"  netops change --plan --kind topology --offline\n  netops change --show PLAN_ID\n" +
			"  netops change --apply PLAN_ID --confirm PLAN_ID\n  netops change --verify EXECUTION_ID",
		Args: a.validate,
		RunE: func(c *cobra.Command, _ []string) error {
			switch {
			case a.plan:
				selected := o.withGlobals(base)
				var err error
				selected.selection, err = ncli.DeviceSelector(c)
				if err != nil {
					return err
				}
				if err := ncli.ValidateCollection(selected.collect, selected.maxAge); err != nil {
					return err
				}
				selected.acquire = selected.acquire || selected.collect
				return r.issuePlan(c, a.kind, selected)
			case a.show != "":
				return r.showChange(c, *base, a.show)
			default:
				return r.runChange(c, *base, a)
			}
		},
	}
	f := cmd.Flags()
	f.BoolVar(&a.plan, "plan", false, "生成并保存设备变更计划")
	f.StringVar(&a.kind, "kind", "", "规划类型：save 保存配置，deploy 脚本下发，topology 接口描述")
	f.StringVar(&a.show, "show", "", "离线审阅计划或执行记录 `REF`")
	f.StringVar(&a.apply, "apply", "", "按已审 `PLAN_ID` 执行，并保存独立回执")
	f.StringVar(&a.verify, "verify", "", "按 `EXECUTION_ID` 只读复核设备状态")
	f.StringVar(&a.confirm, "confirm", "", "执行时须提供已审计划的完整 `DIGEST`")
	if !r.linked && r.operatorEnvironment == nil {
		f.StringArrayVar(&a.keys, "idempotency-key", nil, "仅限人工确认的独立保存计划，指定一次请求键（1 至 128 位，须由 cli 执行）")
		ncli.SetFlagContract(f.Lookup("idempotency-key"), ncli.FlagContract{Requires: []string{"apply", "confirm"}, Effect: "operator"})
		cmd.Example += "\n  netops change --apply SAVE_PLAN_ID --confirm SAVE_PLAN_ID --idempotency-key incident-123"
	}
	cmd.MarkFlagsMutuallyExclusive("plan", "show", "apply", "verify")
	bindOptions(cmd, &o, "deploy")
	bindTopologyEvidence(cmd, &o)
	f.StringVar(&o.description, "description-format", "", "规划拓扑接口描述时使用的模板")
	f.BoolVar(&o.fullNames, "full-port-names", false, "规划拓扑描述时保留完整端口名")
	f.BoolVar(&o.lowercase, "lowercase-ports", false, "规划拓扑描述时使用小写端口名")
	return cmd
}

// Use declared IDs, never an untrusted kind or reference as an operation name.
func planAction(c *cobra.Command, kind string) string {
	switch kind {
	case "save", "deploy":
		return "plan." + kind
	case "topology":
		return readID(c, "plan")
	default:
		return "plan"
	}
}

func (a *changeAction) actionID(c *cobra.Command) string {
	switch {
	case a.plan:
		return planAction(c, a.kind)
	case a.show != "":
		return "show"
	case a.apply != "":
		return "apply"
	case a.verify != "":
		return "verify"
	default:
		return ""
	}
}

func (a *changeAction) validate(c *cobra.Command, args []string) error {
	if id := a.actionID(c); id != "" {
		ncli.SetResultSchema(c, "netops.change."+id+".v1")
	}
	if err := cobra.NoArgs(c, args); err != nil {
		return err
	}
	if err := c.ValidateFlagGroups(); err != nil {
		return err
	}
	if !a.plan && a.show == "" && a.apply == "" && a.verify == "" {
		return fmt.Errorf("%w: 请选择 --plan、--show、--apply 或 --verify", ncli.ErrUsage)
	}
	if a.plan && a.kind != "deploy" && a.kind != "save" && a.kind != "topology" {
		return fmt.Errorf("%w: --plan 须指定 --kind deploy、save 或 topology", ncli.ErrUsage)
	}
	if a.kind == "topology" && c.Flags().Changed("save") {
		return fmt.Errorf("%w: 拓扑变更后如需保存，请另行规划 --kind save", ncli.ErrUsage)
	}
	if a.kind == "save" {
		ref, _ := c.Flags().GetString("snapshot")
		if !evidence.Digest(ref).Valid() || c.Flags().Changed("save") {
			return fmt.Errorf("%w: 独立保存需要 --snapshot，不能附加 --save", ncli.ErrUsage)
		}
	}
	if err := a.validateFlags(c); err != nil {
		return err
	}
	if a.show != "" && !evidence.Digest(a.show).Valid() && !validAttemptID(a.show) {
		return fmt.Errorf("%w: --show 需要完整计划摘要或 32 位执行 ID", ncli.ErrUsage)
	}
	if a.verify != "" && !validAttemptID(a.verify) {
		return fmt.Errorf("%w: --verify 需要 32 位执行 ID", ncli.ErrUsage)
	}
	if a.apply != "" {
		if c.Flags().Changed("idempotency-key") && (len(a.keys) != 1 || !validSaveKey(a.keys[0])) {
			return ncli.WithIssue(fmt.Errorf("%w: --idempotency-key 仅可指定一次，长度 1 至 128，英文字母或数字开头，其余可含 . _ -", ncli.ErrUsage), "idempotency-key", "invalid_value")
		}
		if !evidence.Digest(a.apply).Valid() {
			return fmt.Errorf("%w: --apply 和 --confirm 需要已审计划的完整摘要", ncli.ErrUsage)
		}
		return ncli.ConfirmDigest(evidence.Digest(a.apply), a.confirm)
	}
	return nil
}

func (a *changeAction) validateFlags(c *cobra.Command) error {
	groups := []struct {
		allowed bool
		flags   string
	}{
		{a.plan, "kind snapshot all parallel sample inventory hosts exclude-hosts name exclude-name name-match model exclude-model model-match vendor exclude-vendor platform select exclude save"},
		{a.kind == "deploy", "script script-for backup stop-after-failures success-policy"},
		{a.kind == "topology", "description-format full-port-names lowercase-ports offline live collect max-age"},
		{a.apply != "", "confirm idempotency-key"},
	}
	for _, g := range groups {
		if g.allowed {
			continue
		}
		for flag := range strings.FieldsSeq(g.flags) {
			if c.Flags().Changed(flag) {
				return fmt.Errorf("%w: --%s 不适用于所选变更操作", ncli.ErrUsage, flag)
			}
		}
	}
	return nil
}
