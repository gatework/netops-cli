package suite

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"
)

type schedulePlan struct {
	Environment string           `json:"environment"`
	Enabled     bool             `json:"enabled"`
	Jobs        []collectionTask `json:"jobs"`
	dir         string
}

type collectionTask struct {
	Name        string    `json:"name"`
	Period      string    `json:"period"`
	Source      string    `json:"period_source"`
	Offset      string    `json:"offset_utc"`
	Timeout     string    `json:"timeout"`
	Next        time.Time `json:"next_utc"`
	Args        []string  `json:"argv"`
	Last        []job.Run `json:"last,omitempty"`
	publication chan struct{}
	scope       evidence.Digest
	spec        job.Spec
	bound       time.Duration
	retry       time.Duration
	RetryAfter  string `json:"retry_after"`
}

func readSchedule(ctx context.Context, explicit string, now time.Time) (schedulePlan, error) {
	_, _, _, p, err := databaseProfile(bootstrap.ReloadRoot(ctx), explicit)
	if err != nil {
		return schedulePlan{}, err
	}
	if p == nil || p.Paths.Dir == "" {
		return schedulePlan{}, bootstrap.FieldError("environment")
	}
	paths, err := p.Paths.Module("netops")
	if err != nil {
		return schedulePlan{}, err
	}
	out, err := makeSchedule(p, now)
	if err != nil {
		return schedulePlan{}, err
	}
	out.dir = paths.Jobs()
	return out, bootstrap.CheckManagedPath(p.Paths.Dir, out.dir)
}

// Defaults are distinct from local cache TTLs. Offset is relative to the
// UTC Unix epoch. Slots are stable across restarts and daylight saving time.
func makeSchedule(p *bootstrap.Environment, now time.Time) (schedulePlan, error) {
	defaults := p.Schedule()
	plan := schedulePlan{Environment: p.Name, Enabled: defaults.Enabled, Jobs: []collectionTask{}}
	for i, module := range []string{"netops", "swtele", "fabric", "wireless", "baseline", "firemon"} {
		local := p.Collect.Modules[module].Schedule
		if local == nil || !local.Enabled {
			continue
		}
		policy, err := p.ResolveCollection(module, 0)
		if err != nil {
			return schedulePlan{}, err
		}
		scope := scheduleScope(p.Name, module, local)
		shift, _ := period(local.Offset, defaults.Offset, 0)
		timeout, _ := period(local.Timeout, defaults.Timeout, bootstrap.DefaultScheduleTimeout)
		// All collection classes of this module use the same environment
		// publication lock. A plan belongs to exactly one environment.
		publication := make(chan struct{}, 1)
		for _, class := range classes(module, policy) {
			every, source := period(class.value(local.SchedulePeriods), class.value(defaults.SchedulePeriods), class.interval)
			if every == 0 {
				continue
			}
			offset := (shift + class.phase + time.Duration(i)*class.spacing) % every
			spec, err := job.Aligned(every, offset)
			if err != nil {
				return schedulePlan{}, bootstrap.FieldError("schedule.offset")
			}
			args := class.arguments(module, p.Name, local, every)
			plan.Jobs = append(plan.Jobs, collectionTask{publication: publication, Name: module + "." + class.name, Period: every.String(), Source: source,
				Offset: offset.String(), Timeout: timeout.String(), Next: spec.Next(now), Args: args, scope: scope, spec: spec, bound: timeout, retry: policy.RetryAfter, RetryAfter: policy.RetryAfter.String()})
		}
	}
	return plan, nil
}

// scheduleScope identifies a declared target selection, not inventory contents.
// Repeated selectors are alternative clauses. Order and duplicate terms within
// each clause do not matter, but moving a term between clauses can change scope.
// Retiming a job must not reset its cooldown.
func scheduleScope(environment, module string, local *bootstrap.ModuleSchedule) evidence.Digest {
	clauses := make([]string, 0, len(local.Select))
	for _, expr := range local.Select {
		terms := strings.FieldsFunc(expr, func(r rune) bool { return strings.ContainsRune(", \t\n\r", r) })
		slices.Sort(terms)
		clauses = append(clauses, strings.Join(slices.Compact(terms), ","))
	}
	return evidence.NewHasher("schedule-scope-v1").
		String("environment", environment).String("module", module).
		Bool("all", local.All).Set("select", clauses).Sum()
}

func period(local, project *time.Duration, fallback time.Duration) (time.Duration, string) {
	if local != nil {
		return *local, "environment.yml"
	}
	if project != nil {
		return *project, "gatework.yml"
	}
	return fallback, "builtin"
}

type scheduleClass struct {
	name                          string
	interval, ttl, phase, spacing time.Duration
	flags                         []string
}

func (c scheduleClass) value(p bootstrap.SchedulePeriods) *time.Duration {
	switch c.name {
	case "fast":
		return p.Fast
	case "runtime":
		return p.Runtime
	default:
		return p.RunningConfig
	}
}

// The scheduler can only construct known read-only collection routes.
// A network-wide permission never dispatches a user command or script.
func classes(module string, p bootstrap.ResolvedCollection) []scheduleClass {
	config := scheduleClass{"running_config", bootstrap.DefaultConfigTTL, p.ConfigTTL, time.Hour + 13*time.Minute, 17 * time.Minute, []string{"--kind", "running-config"}}
	var fast []string
	switch module {
	case "swtele":
		fast = []string{"cpu", "memory", "rates", "arp", "mac"}
	case "wireless":
		fast = []string{"clients", "dot1x_sessions", "mac_sessions"}
	case "fabric":
		fast = []string{"macs", "mac_ips"}
	default:
		return []scheduleClass{config}
	}
	var flags []string
	for _, d := range fast {
		flags = append(flags, "--dimension", d)
	}
	return []scheduleClass{
		{"fast", bootstrap.DefaultFastTTL, p.FastTTL, 2 * time.Minute, 5 * time.Minute, flags},
		{"runtime", bootstrap.DefaultRuntimeTTL, p.RuntimeTTL, 19 * time.Minute, 20 * time.Minute, []string{"--kind", "runtime"}},
		config,
	}
}

func (p *schedulePlan) selected(name string) []collectionTask {
	if name == "" {
		return p.Jobs
	}
	i := slices.IndexFunc(p.Jobs, func(task collectionTask) bool { return task.Name == name })
	if i < 0 {
		return nil
	}
	return p.Jobs[i : i+1]
}

func (c scheduleClass) arguments(module, environment string, local *bootstrap.ModuleSchedule, every time.Duration) []string {
	args := []string{"netops"}
	if module != "netops" {
		args = append(args, module)
	}
	args = append(args, "collect", "--environment", environment, "--json")
	if module == "swtele" {
		args = append(args, "--native-only")
	}
	if local.All {
		args = append(args, "--all")
	}
	for _, s := range local.Select {
		args = append(args, "--select="+s)
	}
	args = append(args, c.flags...)
	// Keep arrivals just before the interval boundary from skipping
	// a whole period. A newer manual collection may satisfy this slot.
	// SWTele can only reuse an explicit dimension or a complete mixed
	// batch. A runtime-only or configuration-only batch lacks that proof.
	if module != "firemon" && (module != "swtele" || c.name == "fast") {
		args = append(args, "--max-age", min(c.ttl, every-min(time.Minute, every/10)).String())
	}
	return args
}

// runSlot shares the job timeout with the child. The scheduler runs a
// single loop per job, so at most one slot per job can wait in this FIFO.
// The module still acquires the cross-process lock against manual publishers.
func (task collectionTask) runSlot(ctx context.Context, dispatch func() (string, error)) (string, error) {
	select {
	case task.publication <- struct{}{}:
		defer func() { <-task.publication }()
	case <-ctx.Done():
	}
	// Both cases may be ready at the same time.
	if err := ctx.Err(); err != nil {
		if err == context.DeadlineExceeded {
			return "publication_timeout", err
		}
		return "publication_cancelled", err
	}
	return dispatch()
}
