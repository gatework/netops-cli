package suite

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/operator"
	store "github.com/gatework/netops/store/environment"
)

func TestRoutedChangeUsesReferenceOwner(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", home)
	root := bootstrap.VersionedDir(home)
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	plan, attempt := strings.Repeat("a", 64), strings.Repeat("b", 32)
	db, err := store.OpenWriter(t.Context(), filepath.Join(root, "lab.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	err = db.SaveChange(t.Context(), store.Plan{ID: plan, Module: "fabric", CreatedAt: at}, &store.Attempt{ID: attempt, ObservedAt: at})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"show", "verify"} {
		effect := "read"
		if action == "verify" {
			effect = action
		}
		// Distinct result types exercise the contract of a routed operation.
		properties := input{"reference": input{"type": "string"}, "environment": input{"type": "string"}}
		source := operator.Operation{ID: "netops.change." + action, Effect: effect,
			InputSchema:  input{"type": "object", "properties": properties, "additionalProperties": false},
			OutputSchema: operator.WithResultSchema(input{"type": "string"}),
			Invoke:       func(context.Context, input) (input, error) { return nil, errors.New("wrong owner") }}
		owner := source
		owner.ID = "fabric.change." + action
		owner.OutputSchema = operator.WithResultSchema(input{"type": "object"})
		owner.Invoke = func(_ context.Context, args input) (input, error) {
			doc := newOutcome(action).document()
			doc["result"] = args
			return doc, nil
		}
		netops := boundOperation(routedChange(source, []operator.Operation{source, owner}), "lab")
		reg, err := operator.NewRegistry([]operator.Operation{netops})
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range []string{plan, attempt} {
			args := input{"reference": ref}
			if action == "verify" {
				if _, err := reg.Call(t.Context(), source.ID, args, nil); !errors.Is(err, operator.ErrDenied) {
					t.Fatalf("verification without a grant: %v", err)
				}
			}
			doc, err := reg.Call(t.Context(), source.ID, args, operator.Grants{"verify": true})
			if err != nil {
				t.Fatal(err)
			}
			got := doc["result"].(input)
			if got["reference"] != ref || got["environment"] != "lab" || len(got) != 2 {
				t.Fatalf("owner arguments: %v", got)
			}
		}
	}
}
