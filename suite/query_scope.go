package suite

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
)

// Scope is optional. An explicit empty value must never select the default
// environment, current batch or all devices, even if it came from a script.
func validateQueryScope(in input) error {
	for _, field := range []string{
		"collection", "select", "exclude", "dimension",
		"site", "region", "vrf", "src-region", "dst-region", "src-vrf", "dst-vrf", "to",
		"service", "policy-snapshot",
	} {
		if value, ok := in[field]; ok {
			if err := nonemptyScope(field, value); err != nil {
				return err
			}
		}
	}
	return nil
}

func nonemptyScope(field string, value any) error {
	if s, ok := value.(string); ok {
		if strings.TrimSpace(s) != "" {
			return nil
		}
	} else {
		values, err := conditions(value)
		if err != nil {
			return ncli.WithIssue(err, field, "invalid_value")
		}
		if len(values) > 0 && !slices.ContainsFunc(values, func(s string) bool { return strings.TrimSpace(s) == "" }) {
			return nil
		}
	}
	return ncli.WithIssue(fmt.Errorf("%w: --%s 不能为空，请提供有效范围或移除此参数", ncli.ErrUsage, field), field, "invalid_value")
}

// Typed flags have already acquired their defaults. Validate the user's
// selections before conversion loses the distinction between empty and absent.
func validateQueryFlags(c *cobra.Command) error {
	f := c.Flags()
	for _, name := range []string{
		"environment", "collection", "select", "exclude", "dimension",
		"site", "region", "vrf", "src-region", "dst-region", "src-vrf", "dst-vrf", "to",
		"service", "policy-snapshot", "src-vlan", "dst-vlan", "src-vni", "dst-vni",
	} {
		flag := f.Lookup(name)
		if flag == nil || !flag.Changed {
			continue
		}
		switch flag.Value.Type() {
		case "int":
			if flag.Value.String() == "0" {
				return ncli.WithIssue(fmt.Errorf("%w: --%s 必须大于零", ncli.ErrUsage, name), name, "invalid_value")
			}
		case "stringArray":
			values, err := f.GetStringArray(name)
			if err != nil {
				return err
			}
			if err := nonemptyScope(name, values); err != nil {
				return err
			}
		case "string":
			if err := nonemptyScope(name, flag.Value.String()); err != nil {
				return err
			}
		}
	}
	return nil
}
