package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops-cli/migration"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/operator"
	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/term"
)

// Register adds cross-domain tasks to the operator CLI.
func Register(root *cobra.Command) {
	registerQueries(root)
	root.AddCommand(pathCommand(), describeCommand(), exportCommand(), migrationCommand())
	routeChange(root)
}

func registerQueries(root *cobra.Command) {
	for _, action := range []string{"locate", "check"} {
		var collection string
		var limit, offset int
		var selection, exclusion []string
		op := queryOperation("check", "按设备查看巡检结果", check)
		use := "check"
		validate := cobra.NoArgs
		if action == "locate" {
			op = queryOperation(action, "按 IP 或 MAC 定位终端", locate)
			use = "locate IP或MAC"
			validate = cobra.ExactArgs(1)
		}
		cmd := &cobra.Command{Use: use, Short: op.Description, Args: validate, GroupID: "network", RunE: func(c *cobra.Command, args []string) error {
			env, _ := c.Flags().GetString("environment")
			argsIn := input{"environment": env, "collection": collection, "limit": limit, "offset": offset}
			if action == "locate" {
				argsIn["target"] = args[0]
			} else {
				argsIn["select"], argsIn["exclude"] = selection, exclusion
			}
			doc, err := op.Invoke(c.Context(), argsIn)
			if err != nil {
				return err
			}
			if err := render(c, doc); err != nil {
				return err
			}
			return reportedStatus(doc)
		}}
		cmd.Flags().IntVar(&limit, "limit", defaultQueryRows, "每页行数（1 至 1000）")
		cmd.Flags().IntVar(&offset, "offset", 0, "跳过的结果行数")
		cmd.Flags().StringVar(&collection, "collection", "", "固定采集 ID")
		if action == "check" {
			cmd.Flags().StringArrayVar(&selection, "select", nil, "纳入设备，可重复")
			cmd.Flags().StringArrayVar(&exclusion, "exclude", nil, "排除设备，可重复")
		}
		root.AddCommand(cmd)
	}
}

func describeCommand() *cobra.Command {
	return &cobra.Command{Use: "describe [操作ID]", Short: "查看本版本链接的操作、输入、结果与权限", Args: cobra.MaximumNArgs(1), GroupID: "network", RunE: func(c *cobra.Command, args []string) error {
		ops := Operations()
		if len(args) > 0 {
			op, err := lookup(ops, args[0])
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			if machine(c) {
				return ncli.WriteResult(c.OutOrStdout(), "netops.describe.v1", op, nil)
			}
			return term.Printf(c.OutOrStdout(), "%s\n%s\n命令  %s\n操作权限  %s\n", op.ID, op.Description, strings.Join(op.Route, " "), op.Effect)
		}
		if machine(c) {
			return ncli.WriteResult(c.OutOrStdout(), "netops.describe.v1", ops, nil)
		}
		for _, op := range ops {
			if _, err := fmt.Fprintf(c.OutOrStdout(), "%-36s %-14s %s\n", op.ID, op.Effect, op.Description); err != nil {
				return err
			}
		}
		return nil
	}}
}

func exportCommand() *cobra.Command {
	var dest, id string
	var full bool
	exp := &cobra.Command{Use: "export", Short: "导出结构化 SQLite、私有备份或指定证据的 .txt 原文", Args: cobra.NoArgs, GroupID: "evidence", RunE: func(c *cobra.Command, _ []string) error {
		if dest == "" {
			return fmt.Errorf("%w: 缺少 -o 目标文件", ncli.ErrUsage)
		}
		name, _ := c.Flags().GetString("environment")
		_, _, path, err := database(c.Context(), name)
		if err != nil {
			return err
		}
		if id != "" {
			if !strings.HasSuffix(dest, ".txt") {
				return fmt.Errorf("%w: 设备回显使用 .txt", ncli.ErrUsage)
			}
			err = store.ExportText(c.Context(), path, id, dest)
		} else {
			err = store.Export(c.Context(), path, dest, full)
		}
		if err != nil {
			return fmt.Errorf("导出失败: %w", err)
		}
		if machine(c) {
			return ncli.WriteResult(c.OutOrStdout(), "netops.export.v1", input{"file": dest}, nil)
		}
		return term.Printf(c.OutOrStdout(), "已导出到 %s\n", term.SingleLine(dest))
	}}
	exp.Flags().StringVarP(&dest, "output", "o", "", "新文件路径")
	exp.Flags().StringVar(&id, "evidence", "", "要导出的观测 ID")
	exp.Flags().BoolVar(&full, "private", false, "包括原始资料的私有完整备份")
	exp.MarkFlagsMutuallyExclusive("private", "evidence")
	return exp
}

func migrationCommand() *cobra.Command {
	var preview, rollback bool
	mig := &cobra.Command{Use: "migrate", Short: "核对旧数据目录并迁入环境数据库", GroupID: "evidence", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		explicit, _ := c.Flags().GetString("environment")
		env, name, _, err := database(c.Context(), explicit)
		if err != nil {
			return err
		}
		var r migration.Report
		if rollback {
			r, err = migration.RollbackNames(c.Context(), env.DataRoot(), name)
		} else {
			r, err = migration.Run(c.Context(), env.DataRoot(), name, preview)
		}
		if err != nil {
			r.Issues = append(r.Issues, err.Error())
		}
		if e := showMigration(c, r); e != nil {
			return e
		}
		if err != nil {
			return fmt.Errorf("迁移失败: %w", err)
		}
		if len(r.Issues) > 0 {
			return ncli.ErrNoData
		}
		return nil
	}}
	mig.Flags().BoolVar(&preview, "dry-run", false, "只清点来源、容量和改名冲突")
	mig.Flags().BoolVar(&rollback, "restore-names", false, "校验并还原本次迁移改名的文件")
	mig.MarkFlagsMutuallyExclusive("restore-names", "dry-run")
	return mig
}

func machine(c *cobra.Command) bool {
	j, _ := c.Flags().GetBool("json")
	f, _ := c.Flags().GetString("format")
	return j || f == "json"
}

func render(c *cobra.Command, doc input) error {
	w := c.OutOrStdout()
	if machine(c) {
		return json.NewEncoder(w).Encode(doc)
	}
	rows, _ := doc["result"].([]input)
	for _, r := range rows {
		cols := []string{}
		for _, k := range []string{"module", "device_id", "subject", "kind", "location", "observed_at", "rule", "severity", "status", "collection_id"} {
			if s := safeField(r[k]); s != "" {
				cols = append(cols, term.SingleLine(s))
			}
		}
		if _, err := fmt.Fprintln(w, strings.Join(cols, "  ")); err != nil {
			return err
		}
	}
	if page, ok := doc["pagination"].(input); ok && page["next_offset"] != nil {
		if _, err := fmt.Fprintf(w, "共 %v 条。下一页使用 --offset %v。\n", page["total"], page["next_offset"]); err != nil {
			return err
		}
	}
	issues, _ := doc["issues"].([]input)
	for _, issue := range issues {
		if _, err := fmt.Fprintf(w, "证据不足（%v）。\n", issue["code"]); err != nil {
			return err
		}
	}
	actions, _ := doc["next_actions"].([]input)
	for _, next := range actions {
		if _, err := fmt.Fprintln(w, "可用操作", term.SingleLine(safeField(next["operation"]))); err != nil {
			return err
		}
	}
	return nil
}

func routeChange(root *cobra.Command) {
	cmd, _, err := root.Find([]string{"change"})
	if err != nil {
		return
	}
	original := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		for _, action := range []string{"show", "verify", "apply"} {
			ref, _ := c.Flags().GetString(action)
			if ref == "" {
				continue
			}
			explicit, _ := c.Flags().GetString("environment")
			op, name, found, err := ownerOperation(c.Context(), explicit, ref, action, Operations())
			if err != nil {
				return err
			}
			if !found {
				break
			}
			if action == "apply" {
				op.Route = []string{strings.Split(op.ID, ".")[0], "change", "--apply", ref, "--confirm", ref, "--environment", name}
				op.Usage = strings.Join(op.Route, " ")
				if machine(c) {
					if err := json.NewEncoder(c.OutOrStdout()).Encode(operator.Handoff(op)); err != nil {
						return err
					}
				} else if _, err := fmt.Fprintln(c.OutOrStdout(), op.Usage); err != nil {
					return err
				}
				return reportedExitError(term.ExitUndecided)
			}
			doc, err := op.Invoke(c.Context(), input{"reference": ref, "environment": name})
			if err != nil {
				return err
			}
			return showRouted(c, doc)
		}
		return original(c, args)
	}
}

func changeOwner(ctx context.Context, path, ref string) (string, error) {
	var module string
	err := store.Read(ctx, path, func(db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT module FROM v1_plans WHERE plan_id=?1 UNION SELECT p.module FROM v1_attempts a JOIN v1_plans p USING(plan_id) WHERE a.attempt_id=?1`, ref).Scan(&module)
	})
	return module, err
}

// ownerOperation resolves an existing durable reference; legacy netops references
// remain readable through the original standalone handler.
func ownerOperation(ctx context.Context, explicit, ref, action string, ops []operator.Operation) (operator.Operation, string, bool, error) {
	_, name, path, err := database(ctx, explicit)
	if err != nil {
		return operator.Operation{}, "", false, err
	}
	module, err := changeOwner(ctx, path, ref)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, sql.ErrNoRows) {
		return operator.Operation{}, name, false, nil
	}
	if err != nil {
		return operator.Operation{}, "", false, err
	}
	if module == "netops" {
		return operator.Operation{}, name, false, nil
	}
	op, err := lookup(ops, module+".change."+action)
	return op, name, err == nil, err
}

func showMigration(c *cobra.Command, r migration.Report) error {
	if machine(c) {
		return ncli.WriteResult(c.OutOrStdout(), "netops.migrate.v1", r, nil)
	}
	w := c.OutOrStdout()
	if err := term.Printf(w, "环境 %s  数据库 %s\n", r.Environment, term.SingleLine(r.Database)); err != nil {
		return err
	}
	for _, src := range r.Sources {
		if err := term.Printf(w, "  %-12s %d 个文件，%d 字节\n", src.Module, src.Files, src.Bytes); err != nil {
			return err
		}
	}
	if err := term.Printf(w, "采集目录 %d，旧回显文件 %d，本次改名 %d\n", r.Captures, r.TextFiles, r.Renamed); err != nil {
		return err
	}
	for _, issue := range r.Issues {
		if err := term.Printf(w, "  %s\n", term.SingleLine(issue)); err != nil {
			return err
		}
	}
	return nil
}

type reportedExitError int

func (e reportedExitError) Error() string   { return term.OutcomeStatus(int(e)) }
func (e reportedExitError) ExitStatus() int { return int(e) }

func reportedStatus(doc input) error {
	switch doc["status"] {
	case "partial", "incomplete", "error", "failed":
		return reportedExitError(term.ExitError)
	case "findings":
		return reportedExitError(term.ExitFindings)
	case "invalid":
		return reportedExitError(term.ExitUsage)
	case "needs_review", "requires_operator":
		return reportedExitError(term.ExitUndecided)
	case "interrupted":
		return reportedExitError(term.ExitInterrupted)
	default:
		return nil
	}
}

func showRouted(c *cobra.Command, doc input) error {
	if machine(c) {
		if err := json.NewEncoder(c.OutOrStdout()).Encode(doc); err != nil {
			return fmt.Errorf("write change review: %w", err)
		}
	} else {
		raw, err := json.Marshal(doc["result"])
		if err != nil {
			return fmt.Errorf("read change review: %w", err)
		}
		var fields any
		if err = json.Unmarshal(raw, &fields); err != nil {
			return fmt.Errorf("read change result: %w", err)
		}
		readable, err := yaml.Marshal(fields)
		if err != nil {
			return fmt.Errorf("render change review: %w", err)
		}
		if err := term.Printf(c.OutOrStdout(), "%s  %v\n%s", doc["schema"], doc["status"], term.Sanitize(string(readable))); err != nil {
			return err
		}
	}
	return reportedStatus(doc)
}
