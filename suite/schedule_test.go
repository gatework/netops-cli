package suite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store/runs"
)

func TestProjectSchedule(t *testing.T) {
	t.Parallel()
	p := bootstrap.Environment{Name: "lab"}
	p.Collect.Modules = map[string]bootstrap.CollectionDefaults{
		"swtele":   {Schedule: &bootstrap.ModuleSchedule{Enabled: true, Select: []string{"site=west"}}},
		"baseline": {Schedule: &bootstrap.ModuleSchedule{Enabled: true, All: true}},
		"wireless": {Schedule: &bootstrap.ModuleSchedule{All: true}},
	}
	p.Collect.Modules["swtele"].Schedule.Runtime = new(3 * time.Hour)
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	got, err := makeSchedule(&p, now)
	if err != nil || got.Enabled || len(got.Jobs) != 4 {
		t.Fatal(got, err)
	}
	for i, want := range []string{"30m0s", "3h0m0s", "48h0m0s", "48h0m0s"} {
		item := got.Jobs[i]
		if item.Period != want || !item.Next.After(now) || !slices.Contains(item.Args, "collect") {
			t.Fatal(item)
		}
		if i < 3 && (!slices.Contains(item.Args, "--native-only") || !slices.Contains(item.Args, "--select=site=west")) {
			t.Fatal(item.Args)
		}
	}
	if got.Jobs[2].Next.Equal(got.Jobs[3].Next) {
		t.Fatal("same config slot")
	}
	p.Collect.Modules["swtele"].Schedule.Enabled = false
	after, err := makeSchedule(&p, now)
	if err != nil || len(after.Jobs) != 1 || len(after.selected("swtele.fast")) != 0 {
		t.Fatal(after, err)
	}
}

func TestScheduleSelectorAtLoad(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\nschedule: {enabled: true, fast: 30m}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := bootstrap.Env{App: "netops", Home: root, Environ: map[string]string{
		"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab", "GATEWORK_MODULE": "netops",
	}}
	for _, tc := range []struct {
		schedule string
		valid    bool
	}{
		{"enabled: true, select: [site=lab], runtime: 2h, running_config: 48h", true},
		{"enabled: true, select: ['site=lab role=core', 'id=other']", true},
		{"enabled: true, all: true", true},
		{"enabled: false", true},
		{"enabled: true, all: true, select: [site=lab]", false},
		{"enabled: true, select: []", false},
		{"enabled: true, select: [site=]", false},
		{"enabled: true, select: ['ip=192.0.2.0/33']", false},
		{"enabled: true, select: [site=lab, ' ']", false},
		{"enabled: false, select: [unknown_key=invalid]", false},
	} {
		body := "inventory: devices.yml\ncollect:\n  modules:\n    swtele:\n      schedule: {" + tc.schedule + "}\n"
		if err := os.WriteFile(filepath.Join(dir, "environment.yml"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := env.ReadEnvironment(t.Context(), "lab", "")
		if tc.valid && err != nil || !tc.valid && !errors.Is(err, bootstrap.FieldError("collect.modules.schedule.select")) {
			t.Errorf("schedule %q: got %v", tc.schedule, err)
		}
	}
}

func TestScheduleFastDimensions(t *testing.T) {
	t.Parallel()
	for module, want := range map[string][]string{
		"swtele":   {"cpu", "memory", "rates", "arp", "mac"},
		"wireless": {"clients", "dot1x_sessions", "mac_sessions"},
		"fabric":   {"macs", "mac_ips"},
	} {
		p := bootstrap.Environment{Name: "lab"}
		p.Collect.Modules = map[string]bootstrap.CollectionDefaults{
			module: {Schedule: &bootstrap.ModuleSchedule{Enabled: true, Select: []string{"id=one", "site=other"}}},
		}
		plan, err := makeSchedule(&p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		jobs := plan.selected(module + ".fast")
		if len(jobs) != 1 || jobs[0].Period != "30m0s" {
			t.Fatalf("%s: %v", module, jobs)
		}
		args := jobs[0].Args
		if !slices.Contains(args, "--select=id=one") || !slices.Contains(args, "--select=site=other") ||
			slices.Contains(args, "--all") || slices.Contains(args, "--kind") {
			t.Errorf("%s: unexpected scope %v", module, args)
		}
		var got []string
		for i, arg := range args {
			if arg == "--dimension" && i+1 < len(args) {
				got = append(got, args[i+1])
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s fast dimensions: got %v, want %v", module, got, want)
		}
	}
}

func TestScheduleHistoryScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	const name = "baseline.running_config"
	plan := func(selectors ...string) schedulePlan {
		t.Helper()
		m := &bootstrap.ModuleSchedule{Enabled: true, All: len(selectors) == 0, Select: selectors}
		env := bootstrap.Environment{Name: "lab"}
		env.Collect.Modules = map[string]bootstrap.CollectionDefaults{"baseline": {Schedule: m}}
		p, err := makeSchedule(&env, now)
		if err != nil || len(p.Jobs) != 1 || p.Jobs[0].Name != name {
			t.Fatalf("plan: %v, %v", p, err)
		}
		p.dir = dir
		if err := p.status(ctx); err != nil {
			t.Fatal(err)
		}
		return p
	}
	legacy, err := runs.OpenDir(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Record(ctx, job.Run{Job: name, Status: job.StatusSucceeded, Summary: "completed", Finished: now}); err != nil {
		t.Fatal(err)
	}
	a := plan("site=privateA role=edge", "id=leaf")
	if len(a.Jobs[0].Last) != 0 {
		t.Fatal("attributed an unscoped run to A")
	}
	history, err := a.attempts()
	if err != nil {
		t.Fatal(err)
	}
	failed := job.Run{Job: name, Status: job.StatusFailed, Finished: now, Summary: "exit_1"}
	if err := history.Record(ctx, failed); err != nil {
		t.Fatal(err)
	}
	b := plan("site=privateB")
	if len(b.Jobs[0].Last) != 0 || len(plan().Jobs[0].Last) != 0 {
		t.Fatal("A leaked into B or all")
	}
	other, err := b.attempts()
	if err != nil {
		t.Fatal(err)
	}
	if err := other.begin(ctx, name, now); err != nil {
		t.Fatalf("B inherited A's failure: %v", err)
	}
	if err := other.Record(ctx, job.Run{Job: name, Status: job.StatusSucceeded, Summary: "completed", Finished: now}); err != nil {
		t.Fatal(err)
	}
	restarted := plan("id=leaf", "role=edge,site=privateA", "id=leaf")
	last := restarted.Jobs[0].Last
	if len(last) != 1 || last[0].Summary != "exit_1" {
		t.Fatalf("A lost original failure after A/B/A: %v", last)
	}
	if len(plan("site=privateA", "role=edge", "id=leaf").Jobs[0].Last) != 0 {
		t.Fatal("distinct clause group matched A")
	}
	if err := history.begin(ctx, name, now); !errors.Is(err, errScheduleBackoff) {
		t.Fatalf("A lost its cooldown: %v", err)
	}
	if err := history.Record(ctx, job.Run{Job: name, Summary: "backoff"}); err != nil {
		t.Fatal(err)
	}
	all, err := legacy.Last(ctx, name, 0)
	if err != nil || len(all) != 1 || all[0].Summary != "completed" {
		t.Fatalf("legacy changed: %v, %v", all, err)
	}
}

func TestScheduleHistoryBounded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx := t.Context()
	const name = "baseline.running_config"
	now := time.Now().UTC()
	for i := range runs.DefaultKeep + 3 {
		m := &bootstrap.ModuleSchedule{Select: []string{fmt.Sprintf("site=private%d", i)}}
		p := schedulePlan{dir: dir, Jobs: []collectionTask{{Name: name, retry: time.Minute, scope: scheduleScope("lab", "baseline", m)}}}
		h, err := p.attempts()
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Record(ctx, job.Run{Job: name, Status: job.StatusSucceeded, Summary: "completed", Finished: now}); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one file for every scope: %v, %v", files, err)
	}
	body, err := os.ReadFile(files[0])
	if err != nil || bytes.Contains(body, []byte("private")) {
		t.Fatal("unreadable history or selector leaked")
	}
	var state scheduleState
	if err := json.Unmarshal(body, &state); err != nil || len(state.Attempts) != runs.DefaultKeep || !state.valid(name) {
		t.Fatalf("stored %d rows, %v", len(state.Attempts), err)
	}
}
