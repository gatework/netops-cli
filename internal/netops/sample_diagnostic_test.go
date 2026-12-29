package netops

import (
	"errors"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/term"
)

func TestSampleBusyDiagnostic(t *testing.T) {
	cause := errors.New("private cause")
	for _, reason := range []string{"sample_active", "unknown"} {
		issue := term.Issue{Code: "operation_failed", Reason: reason}
		msg := safeError(term.WithIssue(cause, issue))
		if strings.Contains(msg, cause.Error()) || strings.Contains(msg, "schedule sample status --id 执行ID --environment") != (reason == "sample_active") {
			t.Fatalf("unexpected message %q", msg)
		}
	}
}
