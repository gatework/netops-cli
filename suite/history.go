package suite

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/net-connector/profiles"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

type historyResult struct {
	Environment  string               `json:"environment"`
	Policy       store.Retention      `json:"policy"`
	PolicySource historySources       `json:"policy_source"`
	Summary      store.HistorySummary `json:"summary"`
	Action       string               `json:"action"`
	Backup       *store.ExportReceipt `json:"backup,omitempty"`
}

func describeHistoryFlags(cmd *cobra.Command, action string) {
	flags := cmd.Flags()
	switch action {
	case "prune":
		ncli.SetFlagContract(flags.Lookup("apply"), ncli.FlagContract{Effect: "operator", Requires: []string{"backup", "digest", "writers-migrated", "references-verified"}, Exclusive: []string{"dry-run"}})
		ncli.SetFlagContract(flags.Lookup("dry-run"), ncli.FlagContract{Effect: "offline_read", Exclusive: []string{"apply"}})
	case "rehearse":
		ncli.SetFlagContract(flags.Lookup("backup"), ncli.FlagContract{Required: true})
	case "hold", "release":
		for _, name := range []string{"kind", "owner", "collection-id"} {
			ncli.SetFlagContract(flags.Lookup(name), ncli.FlagContract{Required: true})
		}
	}

}

func historyCommand() *cobra.Command {
	group := &cobra.Command{Use: "history", Short: "检查证据、保护引用和轮替普通采集批次", GroupID: "network"}
	group.AddCommand(historySchedule(), historyHolds(), historyPending(), historyVersions(), historyIndex(), historyCompact())
	for _, entry := range []struct{ action, help string }{
		{"status", "只读预览轮替候选和可释放正文大小"},
		{"verify", "校验所有私有成员、正文与关联完整性"},
		{"hold", "保护外部工件引用的批次"},
		{"release", "释放已撤销的指定引用"},
		{"rehearse", "在私有副本上轮替、校验并演练恢复，保留原始备份"},
		{"prune", "预览或在已切换全部写入端的环境轮替普通批次"},
	} {
		var h store.Hold
		var backup, digest string
		var dryRun, apply, migrated, reviewed bool
		cmd := &cobra.Command{Use: entry.action, Short: entry.help, Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
		ncli.SetResultSchema(cmd, "netops.history."+entry.action+".v1")
		flags := cmd.Flags()
		if entry.action == "hold" || entry.action == "release" {
			flags.StringVar(&h.CollectionID, "collection-id", "", "固定批次 ID")
			flags.StringVar(&h.Kind, "kind", "", "引用类型，例如 report、plan 或 job")
			flags.StringVar(&h.Owner, "owner", "", "引用工件 ID")
		} else if entry.action != "verify" {
			historyFlags(cmd)
		}
		if entry.action == "prune" || entry.action == "rehearse" {
			flags.StringVar(&backup, "backup", "", "保存本次轮替前私有备份的新文件")
		}
		if entry.action == "prune" {
			flags.BoolVar(&dryRun, "dry-run", false, "只预览（默认）")
			flags.BoolVar(&apply, "apply", false, "执行轮替")
			flags.BoolVar(&migrated, "writers-migrated", false, "已完成副本恢复演练及全部写入端切换")
			flags.BoolVar(&reviewed, "references-verified", false, "已登记外部工件、正式报告和任务引用")
			flags.StringVar(&digest, "digest", "", "只允许移除匹配预览摘要的候选集")
		}
		describeHistoryFlags(cmd, entry.action)
		cmd.RunE = func(c *cobra.Command, _ []string) error {
			ctx := c.Context()
			explicit, _ := c.Flags().GetString("environment")
			name, path, policy, err := resolveHistory(ctx, explicit, c)
			if err != nil {
				return err
			}
			action := entry.action
			if action == "prune" {
				if apply && (dryRun || !migrated || !reviewed || !evidence.Digest(digest).Valid() || backup == "") {
					return fmt.Errorf("%w: 执行需要 --digest 预览摘要 --apply --writers-migrated --references-verified --backup 新文件，不能搭配 --dry-run", ncli.ErrUsage)
				}
				if !apply {
					action = "status"
				}
			}
			out, err := manageHistory(ctx, path, name, action, policy, h, backup, evidence.Digest(digest), time.Now().UTC())
			return finishHistory(c, name, action, out, err)
		}
		group.AddCommand(cmd)
	}
	return group
}

func renderHistory(c *cobra.Command, out historyResult) error {
	if machine(c) {
		if out.Summary.CapacityReport == nil {
			return ncli.WriteCommandResult(c, out.statusV1(), nil)
		}
		return ncli.WriteCommandResult(c, out, nil)
	}
	if _, err := fmt.Fprintf(c.OutOrStdout(), "配置保留 %d 版（%s），完整保留 %d 天（%s），按日保留至第 %d 天（%s）\n", out.Policy.ConfigVersions, out.PolicySource.ConfigVersions, out.Policy.FullDays, out.PolicySource.FullDays, out.Policy.DailyDays, out.PolicySource.DailyDays); err != nil {
		return err
	}
	s := out.Summary
	if err := renderHistoryCapacity(c.OutOrStdout(), out); err != nil {
		return err
	}
	_, err := fmt.Fprintf(c.OutOrStdout(), "%s  %s  批次 %d  引用保护 %d  候选 %d  正文 %d B  移除 %d\n摘要 %s\n", out.Environment, out.Action, s.Collections, s.Held, s.Candidates, s.Reclaimable, s.Removed, s.Digest)
	return err
}

func renderHistoryCapacity(w io.Writer, out historyResult) error {
	sample := func(label string, usage *store.Capacity) error {
		if usage == nil {
			return nil
		}
		// Keep the independently pinned CLI build compatible with older kernels.
		if held, ok := any(usage).(interface {
			HeldUsage(kind string) (int, int64)
		}); ok {
			batches, size := held.HeldUsage("")
			risk, amount := held.HeldUsage("fabric_risk")
			if _, err := fmt.Fprintf(w, "%s 引用保护 %d 批，整批正文逻辑占用 %d B，其中 Fabric 未结风险 %d 批、%d B\n", label, batches, size, risk, amount); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(w, "%s  %s  代次 %s\n数据库 %d B  WAL %d B  已用页 %d B  可复用页 %d B  托管备份 %d B  正文 %d B  去重节省 %d B\n可见版本 %d  额外保留 %d 批  配置逻辑占用 %d B  原因 %v\n",
			label, usage.MeasuredAt, usage.Generation, usage.DatabaseBytes, usage.WALBytes, usage.UsedBytes, usage.ReusableBytes, usage.BackupBytes, usage.BodyBytes, usage.DeduplicatedBytes,
			usage.Versions, usage.ExtraRuns, usage.ExtraBytes, usage.Reasons)
		return err
	}
	report := out.Summary.CapacityReport
	if report == nil {
		return sample("当前原库", out.Summary.Capacity)
	}
	source := "原库"
	if out.Action == "rehearse" {
		source = "演练副本"
	}
	if err := sample(source+"回收前", report.SourceBefore); err != nil {
		return err
	}
	if err := sample("私有备份", report.Backup); err != nil {
		return err
	}
	if report.AfterIssue != "" {
		_, err := fmt.Fprintf(w, "%s回收事务已提交。%s 容量测量失败（%s），无需重复回收。\n", source, report.AfterAttemptedAt, report.AfterIssue)
		return err
	}
	return sample(source+"回收后", report.SourceAfter)
}

func manageHistory(ctx context.Context, path, name, action string, p historyPolicy, h store.Hold, backup string, expected evidence.Digest, now time.Time) (historyResult, error) {
	ctx = profiles.WithVersionDialects(ctx)
	out := historyResult{Environment: name, Policy: p.Retention, PolicySource: p.source, Action: action}
	if p.FullDays < 1 || p.DailyDays < p.FullDays || p.DailyDays > 36500 {
		return out, ncli.ErrUsage
	}
	switch action {
	case "verify":
		if err := store.VerifyHistory(ctx, path, name); err != nil {
			return out, err
		}
	case "hold", "release":
		if h.Kind == "" || h.CollectionID == "" || h.Owner == "" {
			return out, ncli.ErrUsage
		}
		if _, err := os.Stat(path); err != nil {
			return out, err
		}
		db, err := store.OpenWriter(ctx, path, name)
		if err != nil {
			return out, err
		}
		if err = errors.Join(db.SetHolds(ctx, []store.Hold{h}, action == "hold"), db.Close()); err != nil {
			return out, err
		}
	case "prune", "rehearse":
		if err := store.CheckHistoryWriter(ctx, path, name); err != nil {
			return out, err
		}
	case "status":
	default:
		return out, ncli.ErrUsage
	}
	var err error
	out.Summary, err = store.PreviewHistory(ctx, path, name, p.Retention, now)
	if err != nil || action != "prune" && action != "rehearse" {
		return out, err
	}
	if expected != "" && out.Summary.Digest != expected {
		return out, store.ErrGenerationChanged
	}
	if backup == "" {
		return out, fmt.Errorf("%w: 需要 --backup 新文件", ncli.ErrUsage)
	}
	if action == "prune" && out.Summary.Candidates == 0 {
		return out, nil
	}
	receipt, err := store.WriteExport(ctx, path, backup, "", true)
	if err != nil {
		return out, err
	}
	out.Backup = &receipt
	if action == "prune" {
		// The preview predates creation of the temporary managed backup.
		before := out.Summary.Capacity
		out.Summary, err = store.PruneHistory(ctx, path, name, backup, p.Retention, now, out.Summary.Digest)
		if report := out.Summary.CapacityReport; report != nil {
			report.SourceBefore = before
		}
		return out, err
	}
	return rehearseHistory(ctx, backup, name, p.Retention, now, out)
}

func rehearseHistory(ctx context.Context, backup, name string, p store.Retention, now time.Time, out historyResult) (historyResult, error) {
	// The rehearsal only mutates disposable replicas. Reopen a separately
	// restored backup and compare the original candidate digest and row counts.
	tmp, err := os.MkdirTemp(filepath.Dir(backup), ".gatework-rehearsal-")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(tmp)
	replica := filepath.Join(tmp, "replica.sqlite")
	if err = store.Export(ctx, backup, replica, true); err != nil {
		return out, err
	}
	out.Summary, err = store.PruneHistory(ctx, replica, name, backup, p, now, out.Summary.Digest)
	if err != nil {
		return out, err
	}
	if err = store.VerifyHistory(ctx, replica, name); err != nil {
		return out, err
	}
	restored := filepath.Join(tmp, "restored.sqlite")
	if err = store.Export(ctx, backup, restored, true); err != nil {
		return out, err
	}
	if err = store.VerifyHistory(ctx, restored, name); err != nil {
		return out, err
	}
	original, err := store.PreviewHistory(ctx, restored, name, p, now)
	if err == nil && (original.Digest != out.Summary.Digest || original.Collections != out.Summary.Collections) {
		err = store.ErrGenerationChanged
	}
	return out, err
}

func historyOperation() operator.Operation {
	return operator.Operation{ID: "netops.history.status", Effect: "read", Description: "预览普通批次轮替范围和保留引用计数", Route: []string{"netops", "history", "status"}, Usage: "netops history status",
		InputSchema:  input{"type": "object", "properties": input{"environment": environmentInput()}, "additionalProperties": false},
		OutputSchema: taskSchema(operator.ResultSchemaFor[historyStatusV1]()),
		Invoke: func(ctx context.Context, in input) (input, error) {
			if operator.DeviceAuthorization(ctx) != nil {
				return nil, operator.ErrDenied
			}
			name, path, policy, err := resolveHistory(ctx, property(in, "environment"), nil)
			if err != nil {
				return nil, err
			}
			out, err := manageHistory(ctx, path, name, "status", policy, store.Hold{}, "", "", time.Now())
			if err != nil {
				return nil, err
			}
			doc := newOutcome("history.status").document()
			doc["result"] = out.statusV1()
			return doc, nil
		}}
}

func finishHistory(c *cobra.Command, name, action string, out historyResult, err error) error {
	if action == "verify" && errors.Is(err, store.ErrConfigIndexMissing) {
		if machine(c) {
			return ncli.WriteCommandResult(c, input{"environment": name, "action": action, "verified": true, "index_required": true, "next_command": "netops history index --environment " + name + " --dry-run"}, nil)
		}
		_, err = fmt.Fprintf(c.OutOrStdout(), "原始证据核验通过。预览轮替前请运行 netops history index --environment %s --dry-run\n", name)
		return err
	}
	if err != nil {
		return err
	}
	return renderHistory(c, out)
}
