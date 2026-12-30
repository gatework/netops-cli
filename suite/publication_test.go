package suite

import (
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
)

// The child uses the same bootstrap and observer as a native collector.
func TestPublicationChild(t *testing.T) {
	if os.Getenv("GATEWORK_PATROL_PIPE") != "3" || os.Getenv("PATROL_TEST_CHILD") != "yes" {
		return
	}
	tree := func() *cobra.Command {
		root := &cobra.Command{Use: "swtele"}
		root.AddCommand(&cobra.Command{Use: "collect", Run: func(*cobra.Command, []string) {}})
		return root
	}
	code := cli.RunAppProcessArgs("swtele", []string{"collect"}, tree, nil, func(ctx context.Context) int {
		evidence.Published(ctx, "swtele", "ledger_batch", "ledger")
		evidence.Published(ctx, "swtele", "collection_id", "collection")
		evidence.Published(ctx, "fabric", "collection_id", "other")
		return 0
	})
	if code != 0 {
		t.Fatalf("process returned %d", code)
	}
}

func TestSchedulePublicationPipe(t *testing.T) {
	t.Parallel()
	root := t.TempDir() + "/gatework"
	if err := os.MkdirAll(root+"/environments/lab/config", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/environments/lab/config/environment.yml", []byte("inventory: inventory.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(root+"/gatework.yml", []byte("layout_version: 4\ndefault_environment: lab\n"), 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestPublicationChild$") // #nosec G204 -- test binary itself.
	cmd.Env = []string{"GATEWORK_HOME=" + root, "HOME=" + root, "PATROL_TEST_CHILD=yes"}
	cmd.Stderr = os.Stderr
	p := schedulePlan{Environment: "lab", dir: t.TempDir()}
	task := collectionTask{Name: "swtele.runtime", scope: evidence.DigestString("scope")}
	// No database exists. Even a successful exit with two IDs is insufficient.
	state, err := p.runPublished(t.Context(), cmd, task)
	if err != nil || state != "unverified" {
		t.Fatal(state, err)
	}
	r, err := patrol.LastReceipt(t.Context(), p.dir, p.Environment, task.Name, task.scope)
	if err != nil || r == nil || r.Ledger != "ledger" || r.Collection != "collection" || r.State != state {
		t.Fatal(r, err)
	}
}
