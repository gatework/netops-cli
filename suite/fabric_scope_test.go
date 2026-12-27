package suite

import (
	"errors"
	"testing"

	ncli "github.com/gatework/netops/v2/cli"
)

func TestFabricScopeAcrossPathAndDiagnosis(t *testing.T) {
	t.Parallel()
	src := FabricScope{Region: "dc1", VLAN: 101, VNI: 500101}
	dst := FabricScope{Region: "dc2", VLAN: 102, VNI: 500102}
	req := DiagnoseRequest{Target: "192.0.2.4", To: "192.0.2.5", SrcScope: src, DstScope: dst}
	in := input{"source": req.Target, "destination": req.To}
	src.add(in, "src")
	dst.add(in, "dst")
	p, err := parsePath(in)
	if err != nil || p.SrcScope != src || p.DstScope != dst {
		t.Fatalf("path: %+v %v", p, err)
	}
	p, err = req.parse()
	if err != nil || p.SrcScope != src || p.DstScope != dst {
		t.Fatalf("diagnose: %+v %v", p, err)
	}
	for key, v := range (input{"src-vlan": 4095, "dst-vni": 16777215, "dst-vlan": 1.5}) {
		original := in[key]
		in[key] = v
		if _, err := parsePath(in); !errors.Is(err, ncli.ErrUsage) {
			t.Fatalf("%s=%v: %v", key, v, err)
		}
		in[key] = original
	}
	req.To = ""
	if _, err := req.parse(); !errors.Is(err, ncli.ErrUsage) {
		t.Fatal("scope accepted without a path")
	}
}

func TestComparisonRequiresPairedVersions(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"a", ""}, {"", "b"}, {"same", "same"}, {"", ""}} {
		q := Comparison{Module: "fabric", Before: "one", After: "one", BeforeEvaluation: pair[0], AfterEvaluation: pair[1]}
		if _, err := compareEvaluations(t.Context(), q); !errors.Is(err, ncli.ErrUsage) {
			t.Fatalf("accepted %v: %v", pair, err)
		}
	}
}
