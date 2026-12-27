package suite

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	network "github.com/gatework/netops-cli/operator"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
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
		source, err := lookup(network.Operations(), "netops.change."+action)
		if err != nil {
			t.Fatal(err)
		}
		source.OutputSchema = operator.WithResultSchema(input{"type": "string"})
		var calls int
		source.Invoke = func(context.Context, input) (input, error) { t.Fatal("wrong owner"); return nil, nil }
		owner := source
		owner.ID = "fabric.change." + action
		owner.OutputSchema = operator.WithResultSchema(input{"type": "object"})
		owner.Invoke = func(_ context.Context, args input) (input, error) {
			calls++
			doc := newOutcome(action).document()
			doc["result"] = args
			return doc, nil
		}
		netops := boundOperation(routedChange(source, []operator.Operation{source, owner}), "lab")
		reg, err := operator.NewRegistry([]operator.Operation{netops})
		if err != nil {
			t.Fatal(err)
		}
		rejected := []input{{"reference": attempt, "select": []string{"site=lab"}}, {"reference": attempt, "exclude": []string{"site=lab"}}}
		allowed := []string{attempt}
		if action == "verify" {
			rejected = append(rejected, input{"reference": plan})
		} else {
			allowed = append(allowed, plan)
		}
		for _, args := range rejected {
			if err := reg.ValidateArguments(source.ID, args); !errors.Is(err, operator.ErrArguments) {
				t.Errorf("%s: accepted %v", source.ID, args)
			}
			if _, err := netops.Invoke(t.Context(), args); err == nil {
				t.Errorf("%s: dispatched %v", source.ID, args)
			}
		}
		if calls != 0 {
			t.Fatal("invalid request reached provider")
		}
		for _, ref := range allowed {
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

func TestChangeContractsRejectBeforeDispatch(t *testing.T) {
	t.Parallel()
	ops := network.Operations()
	for _, action := range []string{"show", "verify"} {
		op, err := lookup(ops, "netops.change."+action)
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			n      int
			filter string
			env    int
			valid  bool
		}{
			{32, "", 64, true}, {32, "", 65, false}, {32, "select", 3, false}, {32, "exclude", 3, false}, {64, "", 3, action == "show"},
		} {
			args := input{"reference": strings.Repeat("a", test.n), "environment": strings.Repeat("e", test.env)}
			if test.filter != "" {
				args[test.filter] = []string{"site=lab"}
			}
			if _, err := op.CommandLine(args); (err == nil) != test.valid {
				t.Errorf("%s %+v: %v", action, test, err)
			}
		}
	}
}
