package suite

import (
	"fmt"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	store "github.com/gatework/netops/v2/store/environment"
)

type holdsResult struct {
	Environment string       `json:"environment"`
	Rows        []store.Hold `json:"rows"`
	NextOffset  int          `json:"next_offset,omitempty"`
}

// Hold owners are private operator data. Keep the inventory local to the CLI.
func historyHolds() *cobra.Command {
	c := &cobra.Command{Use: "holds", Short: "只读列出受保护的批次及引用方", Args: cobra.NoArgs, PreRunE: validateSuiteSettings}
	ncli.SetResultSchema(c, "netops.history.holds.v1")
	var filter store.Hold
	var limit, offset int
	flags := c.Flags()
	flags.StringVar(&filter.CollectionID, "collection-id", "", "固定批次 ID")
	flags.StringVar(&filter.Kind, "kind", "", "引用类型，例如 report、plan 或 job")
	flags.StringVar(&filter.Owner, "owner", "", "引用工件或任务 ID")
	flags.IntVar(&limit, "limit", 100, "每页条数（1 至 500）")
	flags.IntVar(&offset, "offset", 0, "跳过的条数")
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		if limit < 1 || limit > 500 || offset < 0 || offset > 2147483647 {
			return ncli.ErrUsage
		}
		explicit, _ := cmd.Flags().GetString("environment")
		_, name, path, err := database(cmd.Context(), explicit)
		if err != nil {
			return err
		}
		rows, more, err := store.ListHolds(cmd.Context(), path, name, filter, limit, offset)
		if err != nil {
			return err
		}
		out := holdsResult{Environment: name, Rows: rows}
		if more {
			out.NextOffset = offset + len(rows)
		}
		if machine(cmd) {
			return ncli.WriteCommandResult(cmd, out, nil)
		}
		w := cmd.OutOrStdout()
		if _, err := fmt.Fprintf(w, "%s  引用 %d\n", name, len(rows)); err != nil {
			return err
		}
		for _, h := range rows {
			if _, err := fmt.Fprintf(w, "%q  %q  %q\n", h.CollectionID, h.Kind, h.Owner); err != nil {
				return err
			}
		}
		if more {
			_, err = fmt.Fprintf(w, "下一页 --offset %d\n", out.NextOffset)
		}
		return err
	}
	return c
}
