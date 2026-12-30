package suite

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestPathPolicyArguments(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a", 64)
	for _, bad := range []input{
		{"service": ""}, {"service": "tcp/0"}, {"service": "tcp/65536"}, {"service": "tcp/443,80"}, {"service": "tcp/01"}, {"service": "udp/2-3"},
		{"policy-snapshot": ""}, {"policy-snapshot": "latest"}, {"source": "::ffff:192.0.2.1"}, {"source": "00:11:22:33:44:55"},
		{"source": "192.0.2.2"}, {"destination": "2001:db8::1"}, {"select": []string{"site=hq"}},
	} {
		in := input{"source": "192.0.2.1", "destination": "192.0.2.2", "policy-snapshot": id, "service": "udp/53"}
		maps.Copy(in, bad)
		if _, err := parsePath(in); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	args := input{"source": "192.0.2.1", "destination": "192.0.2.2", "policy-snapshot": id, "service": "udp/53"}
	ctx := context.WithValue(t.Context(), assistantKey{}, true)
	if _, err := networkPath(ctx, args); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("unbound assistant read: %v", err)
	}
	ctx = (operator.Operation{}).WithDeviceAuthorization(ctx, func(module string, _ device.Device) bool { return module != "firemon" })
	if _, err := networkPath(ctx, args); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("missing Firemon grant: %v", err)
	}
}

const policyFixture = `hostname edge
ip vrouter "trust-vr"
exit
zone "outside"
exit
zone "inside"
exit
zone "backend"
exit
interface ethernet0/0
  zone "outside"
  ip address 198.51.100.1 255.255.255.0
exit
interface ethernet0/1
  zone "inside"
  ip address 192.0.2.1 255.255.255.0
exit
interface ethernet0/2
  zone "backend"
  ip address 203.0.113.1 255.255.255.0
exit
rule id 1
  action permit
  src-zone "outside"
  dst-zone "inside"
  src-addr "Any"
  dst-addr "Any"
  service "HTTPS"
  name "private-name"
exit
rule id 2
  action deny
  src-zone "outside"
  dst-zone "backend"
  src-addr "Any"
  dst-addr "Any"
  service "Any"
exit
`

func policyArchive(t *testing.T, profile bootstrap.Environment, partial bool) string {
	t.Helper()
	d := device.Device{ID: "edge", Name: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.250")}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "edge-192.0.2.250.txt"), []byte(policyFixture), 0600); err != nil {
		t.Fatal(err)
	}
	req := configuration.ImportRequest{Directory: dir, Scope: configuration.Scope{Targets: []configuration.Target{{Device: d, Topology: yamlfile.Firewall{Name: "edge"}}}}}
	if partial {
		d.ID, d.Name, d.Mgmt = "peer", "peer", netip.MustParseAddr("192.0.2.251")
		req.Scope.Targets = append(req.Scope.Targets, configuration.Target{Device: d, Topology: yamlfile.Firewall{Name: "peer"}})
	}
	set, err := configuration.NewArchive(profile).Import(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return set.ID
}

func TestPathPolicySnapshot(t *testing.T) {
	t.Parallel()
	p := bootstrap.Environment{Name: "lab", CacheDir: t.TempDir()}
	id := policyArchive(t, p, false)
	check := func(ctx context.Context, id, env, endpoint, service, want string) {
		t.Helper()
		q, err := parsePath(input{"source": "198.51.100.9", "destination": endpoint, "service": service, "policy-snapshot": id})
		if err != nil {
			t.Fatal(err)
		}
		q.policy.profile = &p
		doc := newOutcome("path")
		r := pathReport{Environment: env, Source: q.Source, Destination: q.Destination}
		if err := r.assessImpact(ctx, "", q, doc, 0); err != nil {
			t.Fatal(err)
		}
		if len(r.Impact) != 2 || r.Impact[1].Status != "pending" {
			t.Fatal("lost independent service assessment", r.Impact)
		}
		item := r.Impact[0]
		if item.Decision != want || strings.Contains(item.Detail, "private-name") {
			t.Fatalf("want %q got %+v", want, item)
		}
		if want == "" && doc.status != "partial" || want == "deny" && doc.status != "findings" {
			t.Errorf("policy result suppressed in script status: %+v", doc)
		}
		if want == "" {
			if item.Status != "pending" || len(item.Evidence)+len(doc.evidence) > 0 {
				t.Fatalf("unbound evidence: %+v", item)
			}
		} else if item.Status != "matched" || item.Service != service || !slices.Equal(item.Evidence, []string{id}) || !slices.Equal(item.Evidence, doc.evidence) {
			t.Fatalf("missing independent snapshot: %+v", item)
		}
	}
	ctx := t.Context()
	const inside = "192.0.2.10"
	const https = "tcp/443"
	check(ctx, id, "lab", inside, https, "allow")
	check(ctx, id, "lab", "203.0.113.10", https, "deny")
	check(ctx, id, "lab", inside, "udp/53", "")
	check(ctx, id, "other", inside, https, "")
	check(ctx, strings.Repeat("f", 64), "lab", inside, https, "")
	check(ctx, policyArchive(t, p, true), "lab", inside, https, "")
	limited := (operator.Operation{}).WithDeviceAuthorization(ctx, func(module string, _ device.Device) bool { return module != "firemon" })
	check(limited, id, "lab", inside, https, "")
	prior := (operator.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d device.Device) bool { return d.ID != "edge" })
	check(prior, id, "lab", inside, https, "")
	raw, err := snapshot.OpenSetAt(ctx, p.Storage().Snapshots, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(raw.ConfigDir(), "edge-192.0.2.250.txt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	check(ctx, id, "lab", inside, https, "")
}

func TestPathPolicyStandaloneAndAuthorizedAssistant(t *testing.T) {
	diagnosisRoot(t)
	t.Setenv("GATEWORK_HOME", "")
	layout, _, _, _, err := databaseProfile(t.Context(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	p, err := layout.StorageProfile("lab")
	if err != nil {
		t.Fatal(err)
	}
	id := policyArchive(t, p, false)
	args := input{"environment": "lab", "source": "198.51.100.9", "destination": "192.0.2.10", "service": "tcp/443", "policy-snapshot": id}
	assistant := (operator.Operation{}).WithDeviceAuthorization(context.WithValue(t.Context(), assistantKey{}, true), func(_ string, _ device.Device) bool { return true })
	for _, ctx := range []context.Context{t.Context(), assistant} {
		doc, err := networkPath(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := doc["result"].(pathReport)
		if !ok || len(r.Impact) != 2 || r.Impact[0].Decision != "allow" || r.Impact[1].Status != "pending" || doc["status"] != "partial" {
			t.Fatal("bad snapshot without path", doc)
		}
	}
}
