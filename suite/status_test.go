package suite

import "testing"

func TestUnknownOutcomeCannotSucceed(t *testing.T) {
	t.Parallel()
	for _, status := range []any{nil, "", "future_status", "unreported", 7} {
		if err := reportedStatus(input{"status": status}); err == nil {
			t.Errorf("unknown outcome %v accepted", status)
		}
	}
}
