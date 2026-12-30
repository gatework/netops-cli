package suite

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	store "github.com/gatework/netops/v2/store/environment"
)

type historySources struct {
	ConfigVersions string `json:"config_versions"`
	FullDays       string `json:"full_days"`
	DailyDays      string `json:"daily_days"`
}

type historyPolicy struct {
	store.Retention
	source historySources
}

func defaultRetention() historyPolicy {
	var p historyPolicy
	p.ConfigVersions = bootstrap.DefaultConfigVersions
	p.Modules = []string{"netops", "firemon", "baseline", "fabric", "fabric-route", "swtele", "wireless"}
	p.FullDays, p.DailyDays, _ = (bootstrap.HistorySettings{}).Days()
	p.source = historySources{ConfigVersions: "default", FullDays: "default", DailyDays: "default"}
	return p
}

func historyFlags(c *cobra.Command) {
	p := defaultRetention()
	c.Flags().Int("config-versions", p.ConfigVersions, "每台设备保留的变化版本数，含当前版本")
	c.Flags().Int("full-days", p.FullDays, "覆盖环境的全部批次保留天数")
	c.Flags().Int("daily-days", p.DailyDays, "覆盖环境的每日有效证据总保留天数")
}

// Use the same environment snapshot for policy and database. MCP has no flag
// overrides. A CLI default must never mask the environment's retention.
func resolveHistory(ctx context.Context, explicit string, c *cobra.Command) (string, string, historyPolicy, error) {
	_, name, path, profile, err := databaseProfile(ctx, explicit)
	if err != nil {
		return "", "", historyPolicy{}, err
	}
	p := defaultRetention()
	var settings bootstrap.HistorySettings
	if profile != nil {
		settings = profile.History
		if settings.ConfigVersions != nil {
			p.source.ConfigVersions = "environment"
		}
		if settings.FullDays != nil {
			p.source.FullDays = "environment"
		}
		if settings.DailyDays != nil {
			p.source.DailyDays = "environment"
		}
	}
	if c != nil {
		if c.Flags().Changed("config-versions") {
			n, err := c.Flags().GetInt("config-versions")
			if err != nil || n <= 0 {
				return "", "", historyPolicy{}, ncli.WithIssue(ncli.ErrUsage, "config-versions", "invalid_value")
			}
			settings.ConfigVersions = new(bootstrap.RetentionDays(n))
			p.source.ConfigVersions = "flag"
		}
		if c.Flags().Changed("full-days") {
			n, err := c.Flags().GetInt("full-days")
			if err != nil {
				return "", "", historyPolicy{}, err
			}
			settings.FullDays = new(bootstrap.RetentionDays(n))
			p.source.FullDays = "flag"
		}
		if c.Flags().Changed("daily-days") {
			n, err := c.Flags().GetInt("daily-days")
			if err != nil {
				return "", "", historyPolicy{}, err
			}
			settings.DailyDays = new(bootstrap.RetentionDays(n))
			p.source.DailyDays = "flag"
		}
	}
	p.ConfigVersions = settings.Versions()
	p.FullDays, p.DailyDays, err = settings.Days()
	if err != nil {
		return "", "", historyPolicy{}, fmt.Errorf("%w: 需要 1 <= --full-days <= --daily-days <= 36500", ncli.ErrUsage)
	}
	return name, path, p, nil
}
