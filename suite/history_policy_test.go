package suite

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestHistoryRetainsAndRotatesFabricPoints(t *testing.T) {
	t.Parallel()
	if operator.InputValidator(compareOperation().InputSchema)(map[string]any{"module": "fabric-route", "before": "a", "after": "b"}) == nil {
		t.Fatal("private point receipt advertised as comparable module")
	}
	p := defaultRetention()
	for _, module := range []string{"fabric", "fabric-route"} {
		if !slices.Contains(p.Modules, module) {
			t.Errorf("missing %s maintenance policy", module)
		}
	}
}

func TestHistoryPolicyAllEntrypoints(t *testing.T) {
	f := newLocationFixture(t)
	body := "environments:\n  lab:\n    history:\n      full_days: 12\n      daily_days: 36\n"
	if err := os.WriteFile(filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "netops.yml"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"older", "recent"} {
		f.at = time.Now().UTC()
		if id == "older" {
			f.at = f.at.AddDate(0, 0, -10)
		}
		m := f.member(t, id, "192.0.2.5", "west", "blue", 1)
		m.Locations = nil
		f.publish(t, id, m)
	}
	run := func(want error, args ...string) historyResult {
		t.Helper()
		c := historyCommand()
		c.SilenceUsage = true
		c.PersistentFlags().Bool("json", true, "")
		c.PersistentFlags().String("environment", "lab", "")
		c.SetArgs(args)
		var buf bytes.Buffer
		c.SetOut(&buf)
		c.SetErr(&buf)
		err := c.ExecuteContext(t.Context())
		if !errors.Is(err, want) {
			t.Fatalf("args=%q err=%v output=%s", args, err, buf.String())
		}
		if err != nil {
			return historyResult{}
		}
		var out struct{ Result historyResult }
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", buf.String(), err)
		}
		return out.Result
	}
	status := run(nil, "status")
	if status.Policy.FullDays != 12 || status.Policy.DailyDays != 36 || status.PolicySource != (historySources{"default", "environment", "environment"}) || status.Summary.Collections != 2 {
		t.Fatal(status)
	}
	doc, err := historyOperation().Invoke(t.Context(), input{"environment": "lab"})
	if err != nil {
		t.Fatal(err)
	}
	if got := doc["result"].(historyStatusV1); got.Summary.Digest != status.Summary.Digest || got.PolicySource != status.PolicySource || got.Policy.FullDays != 12 {
		t.Fatalf("operator and CLI status differ: %+v", got)
	}
	for _, got := range []historyResult{
		run(nil, "maintain", "--once", "--references-verified", "--writers-migrated"),
		run(nil, "prune", "--dry-run"),
		run(nil, "verify"),
		run(nil, "rehearse", "--backup", filepath.Join(t.TempDir(), "copy.sqlite")),
	} {
		if got.Summary.Digest != status.Summary.Digest || got.PolicySource != status.PolicySource || got.Policy.FullDays != 12 || got.Policy.DailyDays != 36 || got.Summary.Removed != 0 {
			t.Errorf("mismatched policy: %+v", got)
		}
	}
	override := run(nil, "status", "--full-days", "7")
	if override.PolicySource != (historySources{"default", "flag", "environment"}) || override.Policy.FullDays != 7 || override.Policy.DailyDays != 36 || override.Summary.Digest == status.Summary.Digest {
		t.Fatal(override)
	}
	run(ncli.ErrUsage, "status", "--full-days", "0")
	run(ncli.ErrUsage, "maintain", "--once", "--references-verified", "--writers-migrated", "--daily-days", "8")
	run(store.ErrGenerationChanged, "prune", "--digest", string(override.Summary.Digest), "--apply", "--backup", filepath.Join(t.TempDir(), "copy.sqlite"), "--references-verified", "--writers-migrated")
}
