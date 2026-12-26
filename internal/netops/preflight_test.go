package netops

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/ops"
)

type blockedScript struct {
	ops.Session
	deny    error
	checked bool
}

func (s *blockedScript) Preflight(_ context.Context, commands []change.Command, name string, save bool) error {
	s.checked = name == "" && save && len(commands) == 2 && commands[0].Sensitive && commands[1].Sensitive && commands[1].Text == "line two"
	return s.deny
}

func TestScriptReviewPrecedesDurableIntent(t *testing.T) {
	t.Parallel()
	session := &blockedScript{deny: errors.New("denied")}
	p := reviewedPlan{planScope: planScope{Save: true}, Scripts: map[string][]string{"": {"line one", "line two"}}}
	v := scriptResult{Device: testDevice("1")}
	adapter := scriptSession{Session: session, dev: v.Device, save: true}
	err := adapter.PrepareWrites(t.Context(), scriptCommands(p, v.Device))
	if !errors.Is(err, session.deny) || !session.checked || v.Pending != nil || v.Accepted != 0 || v.Saved {
		t.Fatalf("checked=%t result=%+v err=%v", session.checked, v, err)
	}
}
