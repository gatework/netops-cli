package netops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

func validSaveKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for i, ch := range key {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case i > 0 && (ch == '.' || ch == '_' || ch == '-'):
		default:
			return false
		}
	}
	return true
}

// Recheck current ownership even when the request will only replay a receipt.
// Linked operations have separate approval and recovery mechanisms.
func (r Runtime) authorizeSaveKey(ctx context.Context, p reviewedPlan, inv *device.Inventory) error {
	if p.Kind != "save" {
		return ncli.WithIssue(fmt.Errorf("%w: --idempotency-key 仅适用于独立保存计划", ncli.ErrUsage), "idempotency-key", "invalid_value")
	}
	_, caller := operator.CallerFrom(ctx)
	if r.linked || r.operatorEnvironment != nil || caller || operator.ManagedActor(ctx) != "" || operator.ReviewingChange(ctx) || operator.DeviceAuthorization(ctx) != nil || os.Geteuid() < 0 || r.profile == nil {
		return operator.ErrDenied
	}
	for _, d := range p.devices() {
		current, ok := inv.Lookup(d.ID)
		if !ok || current.ExecutionOwner != d.ExecutionOwner || r.profile.OwnerFor(current.ExecutionOwner) != "cli" {
			return operator.ErrDenied
		}
	}
	return nil
}

// The checked plan digest already includes every reviewed target and baseline.
// Never partition by actor or plan: reusing a key with a different binding
// must conflict instead of silently issuing another save.
type saveBinding struct {
	Version     int             `json:"version"`
	Key         evidence.Digest `json:"key_sha256"`
	Environment string          `json:"environment"`
	Actor       string          `json:"actor"`
	Operation   string          `json:"operation"`
	Plan        string          `json:"plan"`
	Attempt     string          `json:"attempt"`
}

type saveReservation struct {
	lock    io.Closer
	dir     string
	binding saveBinding
}

type saveIssueError string

func (s saveIssueError) Error() string { return string(s) }

func saveRequestError(reason, message string) error {
	return term.WithIssue(saveIssueError(message), term.Issue{Code: "save_request_rejected", Field: "idempotency-key", Reason: reason})
}

func (r Runtime) reserveSaveKey(ctx context.Context, p reviewedPlan, inv *device.Inventory, root, plan, key string) (*saveReservation, error) {
	if err := r.authorizeSaveKey(ctx, p, inv); err != nil {
		return nil, err
	}
	hash := evidence.DigestString(key)
	dir := filepath.Join(root, "save-keys", string(hash))
	if err := bootstrap.CheckManagedPath(root, filepath.Join(dir, "binding.json")); err != nil {
		return nil, err
	}
	if err := disk.PrepareDir(filepath.Dir(dir)); err != nil {
		return nil, err
	}
	lock, err := disk.TryLock(dir + ".lock")
	if err != nil {
		return nil, err
	}
	if lock == nil {
		return nil, saveRequestError("in_progress", "该保存请求正在处理，请先核对原执行回执")
	}
	k := &saveReservation{lock: lock, dir: dir, binding: saveBinding{
		Version: 1, Key: hash, Environment: p.Environment, Actor: "uid:" + strconv.Itoa(os.Geteuid()),
		Operation: "netops.change.apply.save", Plan: plan,
	}}
	if err := k.lookup(ctx); err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return k, nil
}

func (k *saveReservation) lookup(ctx context.Context) error {
	st, err := store.OpenExisting(k.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var stored saveBinding
	if err := st.ReadJSON(ctx, "binding.json", 4096, &stored); err != nil {
		return saveRequestError("incomplete", "保存绑定缺失或损坏，请人工核对执行记录")
	}
	k.binding.Attempt = stored.Attempt
	if !validAttemptID(stored.Attempt) || stored != k.binding {
		return saveRequestError("conflict", "保存请求与已有绑定冲突，请核对原计划和操作用户")
	}
	return nil
}

// Bind before opening any device. The directory itself is a tombstone:
// interruption during publication or loss of binding.json must fail closed.
func (k *saveReservation) bind(ctx context.Context, id string) error {
	if err := os.Mkdir(k.dir, 0o700); err != nil {
		return err
	}
	st, err := store.OpenExisting(k.dir)
	if err != nil {
		return err
	}
	k.binding.Attempt = id
	if _, err = st.WriteJSON(ctx, "binding.json", k.binding); err != nil {
		return err
	}
	parent := filepath.Dir(k.dir)
	return errors.Join(disk.SyncDir(parent), disk.SyncDir(filepath.Dir(parent)))
}

func (k *saveReservation) replay(c *cobra.Command, root string) (resultErr error) {
	j, a, err := readAttempt(c.Context(), root, k.binding.Attempt)
	if err != nil {
		return saveRequestError("incomplete", "保存执行回执不可读，请人工核对原执行")
	}
	defer closeAttempt(j, &resultErr)
	if j.Plan != k.binding.Plan || a.Operation != "change.apply" && a.State != "incomplete" {
		return operator.ErrDenied
	}
	var status error
	switch {
	case a.State == "completed" && a.Success:
	case a.State == "failed" && !a.Success:
		status = &exitError{term.ExitError}
	case a.State == "started", a.State == "incomplete", a.State == "uncertain":
		status = &exitError{term.ExitUndecided}
	default:
		return operator.ErrDenied
	}
	return errors.Join(status, printAttempt(c, "apply", a))
}
