package suite

import (
	"context"
	"errors"
	"io/fs"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	store "github.com/gatework/netops/v2/store/environment"
)

// Current reads are scoped to one key and one dimension. The latest attempt
// must itself be the latest usable observation. Never substitute an older
// success for a failed attempt or a late import.
func (r *batchPair) currentPin(ctx context.Context, path, module string, dim evidence.Dimension) (id, gap string, err error) {
	rows, err := store.CurrentDimensionKeys(ctx, path, r.Environment, module, []string{r.DeviceKey}, []evidence.Dimension{dim})
	if errors.Is(err, store.ErrGenerationChanged) {
		return "", "selection_changed", nil
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, store.ErrReplayUnavailable) {
		return "", "member_unavailable", nil
	}
	if err != nil {
		return "", "", err
	}
	if len(rows) != 1 || rows[0].AttemptID == "" {
		return "", "member_unavailable", nil
	}
	s := rows[0]
	if s.Fallback || !s.Status.Complete() || s.MemberFailure != "" || s.Source != cache.SourceCollected ||
		s.ObservedSource != cache.SourceCollected || s.AttemptID != s.CollectionID {
		return s.AttemptID, "independent_observation_required", nil
	}
	return s.CollectionID, "", nil
}

func (r *batchPair) selectCurrent(ctx context.Context, path string, sources []portPin, t *taskResult) error {
	for i, source := range sources {
		id, gap, err := r.currentPin(ctx, path, source.module, source.dim)
		if err != nil {
			return err
		}
		if gap != "" {
			t.gapAt(source.module+"."+gap, id, r.DeviceKey)
			continue
		}
		sources[i].id = id
	}
	r.ConfigurationID, r.RuntimeID = sources[0].id, sources[1].id
	return nil
}

// Recheck the indexes after replay. Concurrent publication may have changed
// either source. Keep the pinned facts for audit but withhold the comparison.
func (r *batchPair) confirmCurrent(ctx context.Context, path string, sources []portPin, t *taskResult) error {
	for _, source := range sources {
		id, gap, err := r.currentPin(ctx, path, source.module, source.dim)
		if err != nil {
			return err
		}
		if gap != "" || id != source.id {
			t.gapAt(source.module+".selection_changed", source.id, r.DeviceKey)
		}
	}
	return nil
}
