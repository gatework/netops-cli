package suite

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	native "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func currentPortArgs(args input) input {
	in := maps.Clone(args)
	delete(in, "configuration_id")
	delete(in, "runtime_id")
	in["current"] = true
	return in
}

func TestPortCheckCurrent(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	args := publishPortSamples(t, portConfiguration(at, "no shutdown"), portTelemetry(at, "s1", portUp), portTelemetry(at.Add(time.Second), "s2", portShut))
	current := currentPortArgs(args)
	got := callPortCheck(t, current)
	args["runtime_id"] = "s2"
	want := callPortCheck(t, args)
	want.Result.Selection = "current"
	if !reflect.DeepEqual(got, want) || got.Status != "findings" {
		t.Fatalf("current did not reproduce the newest pinned pair: %+v", got)
	}
	argv, err := portSpec.operation().CommandLine(current)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	cli := native.Runtime{Extend: Register, Out: &out, Err: &diag}
	code := cli.Run(t.Context(), argv[1:])
	var doc portDocument
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || !reflect.DeepEqual(got, doc) {
		t.Fatalf("CLI %d %q: %v %s %s", code, argv, err, &diag, &out)
	}
}

func TestPortCheckCurrentMissingSource(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	args := publishPortSamples(t, portConfiguration(at, "shutdown"))
	got := callPortCheck(t, currentPortArgs(args))
	if got.Status != "partial" || got.Result.RuntimeID != "" || got.Result.ConfigurationID != "b1" ||
		got.Result.Configuration == nil || got.Result.AdminComparison != "unknown" || len(got.Issues) != 1 ||
		got.Issues[0].Code != "swtele.member_unavailable" || got.Result.NextStep != "select_fresh_runtime_batch" {
		t.Fatalf("unexpected missing runtime: %+v", got)
	}
}

func TestPortCheckCurrentRejectsSubstitution(t *testing.T) {
	for _, kind := range []string{"reused", "fallback", "failed", "late"} {
		t.Run(kind, func(t *testing.T) {
			at := time.Now().UTC().Add(-time.Minute)
			s := portTelemetry(at.Add(time.Second), "s2", portShut)
			r := &s.Devices[0].Receipt
			switch kind {
			case "reused", "fallback":
				source := cache.SourceReused
				if kind == "fallback" {
					source = cache.SourceFallback
				}
				r.Source = source
				r.Dimensions[0].Source = source
				r.Dimensions[0].Commands[0].Source = source
			case "failed":
				s.Devices[0] = store.Member{Device: s.Devices[0].Device, Receipt: cache.Receipt{
					Device: r.Device, Source: cache.SourceUnavailable, LastAttempt: s.Finished, Failure: "timeout",
				}}
			case "late":
				s = portTelemetry(at.Add(-time.Second), "s2", portShut)
				s.Finished = at.Add(time.Second)
			}
			args := publishPortSamples(t, portConfiguration(at, "no shutdown"), portTelemetry(at, "s1", portUp), s)
			got := callPortCheck(t, currentPortArgs(args))
			if got.Status != "partial" || got.Result.Runtime != nil || got.Result.RuntimeID != "" || got.Result.AdminComparison != "unknown" ||
				len(got.Issues) != 1 || got.Issues[0].CollectionID != "s2" || got.Issues[0].Code != "swtele.independent_observation_required" {
				t.Fatalf("accepted substitute: %+v", got)
			}
			if pinned := callPortCheck(t, args); pinned.Status != "ok" || pinned.Result.RuntimeID != "s1" {
				t.Fatalf("pinned selection was changed: %+v", pinned)
			}
		})
	}
}

func TestPortCheckCurrentRejectsChangedSelection(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	root := diagnosisRoot(t)
	publish := func(s store.Collection) {
		t.Helper()
		if err := store.Publish(t.Context(), root, "lab", s); err != nil {
			t.Fatal(err)
		}
	}
	cfg := portConfiguration(at, "no shutdown")
	publish(cfg)
	publish(portTelemetry(at, "s1", portUp))
	_, _, path, err := database(t.Context(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	var r portCheck
	r.Environment, r.DeviceKey = "lab", cfg.Devices[0].Receipt.DeviceKey()
	sources := []portPin{{module: "baseline", dim: "configuration"}, {module: "swtele", dim: "interfaces"}}
	outcome := newOutcome("port.check")
	if err := r.selectCurrent(t.Context(), path, sources, outcome); err != nil {
		t.Fatal(err)
	}
	publish(portTelemetry(at.Add(time.Second), "s2", portShut))
	if err := r.confirmCurrent(t.Context(), path, sources, outcome); err != nil {
		t.Fatal(err)
	}
	r.conclude(outcome)
	if r.RuntimeID != "s1" || outcome.status != "partial" || r.NextStep != "retry_current_selection" || r.LinkObservation != "unknown" {
		t.Fatalf("new publication was ignored: %+v %+v", r, outcome.issues)
	}
}

func TestPortCheckRequiresOneSelection(t *testing.T) {
	op := portSpec.operation()
	base := input{"port": "Gi1/0/1", "device_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	for _, extra := range []input{
		{}, {"configuration_id": "b1"}, {"runtime_id": "s1"}, {"current": false}, {"current": "true"},
		{"current": true, "configuration_id": "b1"}, {"current": true, "runtime_id": "s1"},
		{"current": true, "configuration_id": "b1", "runtime_id": "s1"},
		{"current": false, "configuration_id": "b1", "runtime_id": "s1"},
	} {
		args := maps.Clone(base)
		maps.Copy(args, extra)
		if doc, err := op.Invoke(t.Context(), args); !errors.Is(err, operator.ErrArguments) || doc != nil {
			t.Fatalf("accepted %v: %v %v", extra, doc, err)
		}
		if _, err := op.CommandLine(args); !errors.Is(err, operator.ErrArguments) {
			t.Fatalf("generated argv for %v: %v", extra, err)
		}
	}
}

func TestPortCheckCurrentEmptyStore(t *testing.T) {
	diagnosisRoot(t)
	args := input{"environment": "lab", "port": "Gi1/0/1", "device_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "current": true}
	got := callPortCheck(t, args)
	if got.Status != "partial" || len(got.Issues) != 2 || len(got.Evidence) != 0 ||
		got.Result.ConfigurationID != "" || got.Result.RuntimeID != "" || got.Result.LinkObservation != "unknown" {
		t.Fatalf("empty store was treated as evidence: %+v", got)
	}
}

func TestPortCheckFutureSecondaryProbe(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	runtime := portTelemetry(at, "s1", portUp)
	member := &runtime.Devices[0]
	out := member.Capture.Outputs[0]
	out.Command = "show interfaces description"
	out.Raw = "Interface              Status         Protocol Description\nGi1/0/1                up             up       PRIVATE_SENTINEL\n"
	out.RecordedAt = at.Add(2 * time.Minute)
	member.Capture.Outputs = append(member.Capture.Outputs, out)
	dim := &member.Receipt.Dimensions[0]
	proof := dim.Commands[0]
	proof.Command, proof.Digest, proof.ObservedAt = out.Command, out.Digest(), out.RecordedAt
	*dim = cache.SummarizeCommands(dim.Dimension, append(dim.Commands, proof))
	runtime.Finished = out.RecordedAt
	args := publishPortSamples(t, portConfiguration(at, "no shutdown"), runtime)
	for _, in := range []input{args, currentPortArgs(args)} {
		got := callPortCheck(t, in)
		if got.Status != "partial" || got.Result.LinkObservation != "unknown" || len(got.Issues) != 1 ||
			got.Issues[0].Code != "swtele.time_unverified" {
			t.Fatalf("failed to check the whole probe interval: %+v", got)
		}
	}
}

func TestPortCheckCLIInvalidSelection(t *testing.T) {
	diagnosisRoot(t)
	for _, tc := range []struct {
		args  []string
		field string
	}{
		{[]string{"--current=false"}, "current"},
		{[]string{"--current", "--port", "invalid port"}, "port"},
		{[]string{"--current", "--device-key", "other"}, "device_key"},
		{[]string{"--current", "--runtime-id", "s1"}, ""},
		{[]string{"--configuration-id", "b1"}, ""},
		{[]string{"--current", "--collect"}, ""},
	} {
		var out, diag bytes.Buffer
		cli := native.Runtime{Extend: Register, Out: &out, Err: &diag}
		args := []string{"port-check", "--environment", "lab", "--port", "Gi1/0/1", "--device-key", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--json"}
		code := cli.Run(t.Context(), append(args, tc.args...))
		var doc struct {
			Operation, Status string
			Result            any
			Issues            []struct{ Code, Field string }
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 2 || doc.Status != "invalid" || doc.Operation != "netops.port.check" ||
			doc.Result != nil || len(doc.Issues) != 1 || doc.Issues[0].Code != "invalid_arguments" || doc.Issues[0].Field != tc.field {
			t.Errorf("%q: exit %d, %v: %s %s", tc.args, code, err, &out, &diag)
		}
	}
}

func TestInspectionRequiredFlagsAndSettings(t *testing.T) {
	diagnosisRoot(t)
	for _, spec := range inspections {
		for _, invalid := range [][]string{{}, {"--device-key", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"--settings", "unused"}, {"--env-file", "unused"}, {"--no-settings"}} {
			var out, diag bytes.Buffer
			cli := native.Runtime{Extend: Register, Out: &out, Err: &diag}
			args := []string{spec.name + "-check", "--environment", "lab", "--json"}
			if len(invalid) > 0 && invalid[0] != "--device-key" {
				args = append(args, "--device-key", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
				if spec.name != "clock" {
					args = append(args, "--port", "Gi1/0/1")
				}
				if spec.name == "uplink" {
					args = append(args, "--previous-id", "before", "--runtime-id", "after")
				} else {
					args = append(args, "--current")
				}
			}
			code := cli.Run(t.Context(), append(args, invalid...))
			var doc struct {
				Operation, Status string
				Issues            []struct{ Code string }
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 2 || doc.Status != "invalid" || doc.Operation != "netops."+spec.name+".check" || len(doc.Issues) != 1 || doc.Issues[0].Code != "invalid_arguments" {
				t.Errorf("%q %q: exit %d, %v: %s %s", args, invalid, code, err, &out, &diag)
			}
		}
	}
}
