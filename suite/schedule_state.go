package suite

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/runs"
)

const (
	scheduleVersion   = 2
	scheduleLimit     = 1 << 20
	scheduleStopDelay = 10 * time.Second
)

var (
	errScheduleBackoff = errors.New("schedule: retry window or state capacity reached")
	errScheduleState   = errors.New("schedule: invalid history")
	scheduleExit       = regexp.MustCompile(`^exit_(-1|[0-9]{1,3})$`)
)

// The public Run and the existing strict runs reader remain unchanged.
// Attempts are ordered newest first. Guards survive history compaction.
type scheduleState struct {
	Version  int                            `json:"version"`
	Job      string                         `json:"job"`
	Attempts []scopedAttempt                `json:"attempts"`
	Guards   map[evidence.Digest]retryGuard `json:"guards"`
}

type scopedAttempt struct {
	Scope evidence.Digest `json:"scope_id"`
	Run   job.Run         `json:"run"`
}

type retryGuard struct {
	Until time.Time `json:"until"`
	// No terminal result means dispatch was reserved but not confirmed.
	Outcome *job.Run `json:"outcome,omitempty"`
}

type attemptHistory struct {
	st    *store.Store
	tasks map[string]collectionTask
	stop  context.CancelCauseFunc
}

func (p *schedulePlan) attempts() (*attemptHistory, error) {
	st, err := store.Open(p.dir)
	if err != nil {
		return nil, err
	}
	h := &attemptHistory{st: st, tasks: make(map[string]collectionTask, len(p.Jobs))}
	for _, task := range p.Jobs {
		if !task.scope.Valid() || task.retry <= 0 {
			return nil, errScheduleState
		}
		h.tasks[task.Name] = task
	}
	return h, nil
}

func scheduleFile(name string) string {
	return store.Name(name) + ".schedule-v2.json"
}

func (h *attemptHistory) Last(ctx context.Context, name string, n int) ([]job.Run, error) {
	task, ok := h.tasks[name]
	if !ok {
		return nil, errScheduleState
	}
	s, err := h.load(ctx, task)
	if err != nil {
		return nil, err
	}
	var matches []job.Run
	for _, a := range s.Attempts {
		if a.Scope == task.scope {
			matches = append(matches, a.Run)
			if len(matches) == n {
				break
			}
		}
	}
	if g := s.Guards[task.scope]; len(matches) == 0 && g.Outcome != nil && time.Now().Before(g.Until) {
		matches = append(matches, *g.Outcome)
	}
	// Like runs.History, return the chosen window oldest to newest.
	slices.Reverse(matches)
	return matches, nil
}

func (h *attemptHistory) Record(ctx context.Context, r job.Run) error {
	// Preflight refusals never overwrite a real attempt or extend its timer.
	switch r.Summary {
	case "backoff", "policy_changed", "history_error", "publication_timeout", "publication_cancelled":
		return nil
	}
	return h.update(ctx, r.Job, func(s *scheduleState, task collectionTask) error {
		s.expire(r.Finished)
		s.add(task.scope, r, task.retry)
		return nil
	})
}

func (h *attemptHistory) load(ctx context.Context, task collectionTask) (*scheduleState, error) {
	var state scheduleState
	err := h.st.ReadJSON(ctx, scheduleFile(task.Name), scheduleLimit, &state)
	if errors.Is(err, store.ErrNotFound) {
		return h.legacy(ctx, task)
	}
	if err != nil {
		return nil, fmt.Errorf("schedule: read history: %w", err)
	}
	if !state.valid(task.Name) {
		return nil, errScheduleState
	}
	return &state, nil
}

// Only a known, tagged selection has provenance. Never assign an unscoped
// legacy run to the current plan. Reading status never migrates a file.
func (h *attemptHistory) legacy(ctx context.Context, task collectionTask) (*scheduleState, error) {
	old, err := runs.OpenDir(h.st.Root(), 0)
	if err != nil {
		return nil, err
	}
	rows, err := old.Last(ctx, task.Name, 0)
	if err != nil {
		return nil, err
	}
	state := &scheduleState{Version: scheduleVersion, Job: task.Name, Attempts: []scopedAttempt{}, Guards: make(map[evidence.Digest]retryGuard)}
	for _, r := range rows {
		tagged, ok := strings.CutPrefix(r.Summary, "scope-v1:")
		if !ok {
			continue
		}
		id, summary, ok := strings.Cut(tagged, ":")
		if !ok || !evidence.Digest(id).Valid() || r.Job != task.Name {
			return nil, errScheduleState
		}
		if summary == "backoff" {
			continue
		}
		r.Summary = summary
		if !validScheduleRun(r, task.Name) {
			return nil, errScheduleState
		}
		state.add(evidence.Digest(id), r, task.retry)
	}
	return state, nil
}

func (s *scheduleState) valid(name string) bool {
	if s.Version != scheduleVersion || s.Job != name || s.Attempts == nil || s.Guards == nil ||
		len(s.Attempts) > runs.DefaultKeep || len(s.Guards) > runs.DefaultKeep || !slices.IsSortedFunc(s.Attempts, byFinished) {
		return false
	}
	for _, a := range s.Attempts {
		if !a.Scope.Valid() || !validScheduleRun(a.Run, name) {
			return false
		}
	}
	for scope, g := range s.Guards {
		if !scope.Valid() || g.Until.IsZero() {
			return false
		}
		if r := g.Outcome; r != nil && (r.Status == job.StatusSucceeded || !validScheduleRun(*r, name) || !g.Until.After(r.Finished)) {
			return false
		}
	}
	return true
}

func validScheduleRun(r job.Run, name string) bool {
	if r.Job != name || r.Finished.IsZero() || r.Finished.Before(r.Started) || len(r.Codes) > 16 {
		return false
	}
	for _, code := range r.Codes {
		if !code.Valid() {
			return false
		}
	}
	switch r.Status {
	case job.StatusSucceeded:
		return r.Summary == "completed"
	case job.StatusFailed:
		return r.Summary == "" || r.Summary == "policy_changed" || r.Summary == "start_failed" || scheduleExit.MatchString(r.Summary)
	case job.StatusCancelled:
		return r.Summary == ""
	}
	return false
}

func byFinished(a, b scopedAttempt) int {
	return b.Run.Finished.Compare(a.Run.Finished)
}

func (s *scheduleState) add(scope evidence.Digest, r job.Run, retry time.Duration) {
	if previous := s.latest(scope); previous == nil || !previous.Finished.After(r.Finished) {
		delete(s.Guards, scope)
		if r.Status != job.StatusSucceeded {
			s.Guards[scope] = retryGuard{Until: r.Finished.Add(retry), Outcome: &r}
		}
	}
	s.Attempts = slices.Insert(s.Attempts, 0, scopedAttempt{scope, r})
	slices.SortStableFunc(s.Attempts, byFinished)
	s.Attempts = s.Attempts[:min(len(s.Attempts), runs.DefaultKeep)]
}

func (s *scheduleState) latest(scope evidence.Digest) *job.Run {
	for i := range s.Attempts {
		if s.Attempts[i].Scope == scope {
			return &s.Attempts[i].Run
		}
	}
	return s.Guards[scope].Outcome
}

// Reserve before starting the child. A crash or failed final write keeps a
// conservative hold through the child timeout, shutdown grace and retry window.
func (h *attemptHistory) begin(ctx context.Context, name string, now time.Time) error {
	return h.update(ctx, name, func(s *scheduleState, task collectionTask) error {
		if s.blocked(task, now) {
			return errScheduleBackoff
		}
		s.expire(now)
		if _, replacing := s.Guards[task.scope]; !replacing && len(s.Guards) >= runs.DefaultKeep {
			return errScheduleBackoff
		}
		s.Guards[task.scope] = retryGuard{Until: now.Add(task.bound).Add(scheduleStopDelay).Add(task.retry)}
		return nil
	})
}

func (s *scheduleState) blocked(task collectionTask, now time.Time) bool {
	if g, exists := s.Guards[task.scope]; exists && g.Outcome == nil {
		return now.Before(g.Until)
	}
	// Explicit retry changes apply to this selection, including a shorter
	// operator-configured recovery window. Other selections keep their expiry.
	last := s.latest(task.scope)
	return last != nil && last.Status != job.StatusSucceeded && now.Before(last.Finished.Add(task.retry))
}

func (s *scheduleState) expire(now time.Time) {
	for scope, g := range s.Guards {
		if !now.Before(g.Until) {
			delete(s.Guards, scope)
		}
	}
}

func (h *attemptHistory) update(ctx context.Context, name string, change func(*scheduleState, collectionTask) error) (err error) {
	defer func() {
		if err != nil && !errors.Is(err, errScheduleBackoff) && h.stop != nil {
			h.stop(fmt.Errorf("schedule: history unavailable: %w", err))
		}
	}()
	task, ok := h.tasks[name]
	if !ok {
		return errScheduleState
	}
	lock, err := h.st.Lock(ctx, "schedule-v2/"+name, 10*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	state, err := h.load(ctx, task)
	if err != nil {
		return err
	}
	if err := change(state, task); err != nil {
		return err
	}
	if !state.valid(name) {
		return errScheduleState
	}
	_, err = h.st.WriteJSONLimit(ctx, scheduleFile(name), state, scheduleLimit)
	return err
}
