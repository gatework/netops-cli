package suite

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gatework/netops/v2/patrol"
)

// runPublished records only regular attempts. Manual runs and ticket sampling
// never acquire a regular round ID. Missing commit evidence is not a success
// for comparison, even if the collector exited successfully.
func (p *schedulePlan) runPublished(ctx context.Context, cmd *exec.Cmd, task collectionTask) (string, error) {
	if strings.HasPrefix(task.Name, "netops.") {
		return "completed", cmd.Run()
	}
	read, write, err := os.Pipe()
	if err != nil {
		return "receipt_error", err
	}
	defer read.Close()
	defer write.Close()
	cmd.ExtraFiles = []*os.File{write}
	cmd.Env = append(cmd.Environ(), "GATEWORK_PATROL_PIPE=3")
	r := patrol.Round{Job: task.Name, Scope: string(task.scope), At: time.Now().UTC(), Environment: p.Environment, State: "running"}
	if err := patrol.Record(ctx, p.dir, r); err != nil {
		return "receipt_error", err
	}
	err = cmd.Run()
	r.Finished = time.Now().UTC()
	_ = write.Close()
	_ = read.SetReadDeadline(time.Now().Add(time.Second))
	var ids struct {
		Collection string `json:"collection_id"`
		Ledger     string `json:"ledger_batch"`
		Snapshot   string `json:"snapshot_id"`
	}
	proof := json.NewDecoder(io.LimitReader(read, 4096)).Decode(&ids)
	r.Collection, r.Ledger, r.Snapshot = ids.Collection, ids.Ledger, ids.Snapshot
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	switch {
	case err != nil:
		r.State = "failed"
	case proof != nil:
		r.State = "unpublished"
	default:
		r.State = "completed"
		_, _, path, _, e := databaseProfile(finish, p.Environment)
		if e != nil || r.Confirm(finish, path) != nil {
			r.State = "unverified"
		}
	}
	if save := patrol.Record(finish, p.dir, r); err == nil {
		return r.State, save
	}
	return r.State, err
}
