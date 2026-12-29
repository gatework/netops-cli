package archive

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
)

// Version is the only accepted archive wire version.
const Version = 3
const maxBytes = 64 << 20
const maxFrame = 64 << 10

// Receipt records independent server, local durability and cleanup evidence.
type Receipt struct {
	ServerVerified bool   `json:"server_verified"`
	ServerPath     string `json:"server_path,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	Bytes          int    `json:"bytes"`
	LocalPath      string `json:"local_path,omitempty"`
	LocalDurable   bool   `json:"local_durable"`
	Cleaned        bool   `json:"cleaned"`
}
type frame struct {
	Version int    `json:"version"`
	Op      string `json:"op"`
	Run     string `json:"run,omitempty"`
	File    string `json:"file,omitempty"`
	Fixed   bool   `json:"fixed,omitempty"`
	Bytes   int    `json:"bytes,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Path    string `json:"path,omitempty"`
	Code    string `json:"code,omitempty"`
}
type wire struct {
	r *bufio.Reader
	w io.Writer
}

func (w wire) send(f frame) error {
	f.Version = Version
	body, e := json.Marshal(f)
	if e != nil {
		return e
	}
	body = append(body, '\n')
	n, e := w.w.Write(body)
	if e == nil && n != len(body) {
		e = io.ErrShortWrite
	}
	return e
}
func (w wire) receive() (frame, error) {
	var f frame
	body, e := w.r.ReadSlice('\n')
	if e != nil || len(body) > maxFrame {
		return f, failure.New(failure.CodeProtocol, "archive: frame")
	}
	if e = json.Unmarshal(body, &f); e != nil || f.Version != Version {
		return f, failure.New(failure.CodeProtocol, "archive: version")
	}
	if f.Code != "" {
		return f, failure.New(failure.CodeUnconfirmed, "archive: remote").Because(f.Code)
	}
	return f, nil
}
func (w wire) startUpload(run, file string, fixed bool) error {
	if err := w.send(frame{Op: "prepare", Run: run, File: file, Fixed: fixed}); err != nil {
		return err
	}
	f, err := w.receive()
	if err != nil {
		return err
	}
	if f.Op != "ready" {
		return protocolError("not_ready")
	}
	return nil
}

func leaf(s string) bool {
	return s != "" && s != "." && s != ".." && filepath.Base(s) == s && !strings.ContainsAny(s, "\\/\x00\r\n") && len(s) < 230
}
func protocolError(reason string) error {
	return failure.New(failure.CodeProtocol, "archive").Because(reason)
}

// Serve handles one transaction under the administrator-configured root.
// The receive root is dedicated to v3; legacy workers and external producers
// must be stopped before use. Unknown versions never touch the filesystem.
func Serve(ctx context.Context, root string, in io.Reader, out io.Writer) error {
	w := wire{r: bufio.NewReaderSize(in, maxFrame+1), w: out}
	f, err := w.receive()
	if err != nil {
		return err
	}
	if !filepath.IsAbs(root) {
		return protocolError("absolute_root_required")
	}
	if f.Op == "probe" {
		if err = prepareDirectories(root); err != nil {
			return err
		}
		return w.send(frame{Op: "ready"})
	}
	if f.Op != "prepare" || !leaf(f.File) || !leaf(f.Run) {
		return protocolError("invalid_request")
	}
	p, err := prepare(ctx, root, f)
	if err != nil {
		_ = w.send(frame{Op: "failed", Code: "destination_unavailable"})
		return err
	}
	defer p.files.Close()
	defer p.lock.Close()
	if err = w.send(frame{Op: "ready"}); err != nil {
		return err
	}
	next, err := w.receive()
	if err != nil {
		return err
	}
	if next.Op != "verify" {
		return protocolError("verify_required")
	}
	body, info, err := p.snapshot(ctx)
	if err != nil {
		return err
	}
	server, err := store.Open(filepath.Join(root, "archive"))
	if err != nil {
		return err
	}
	relative := time.Now().In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02") + "/" + f.Run + "/" + f.File
	rec, err := server.Write(ctx, relative, body)
	if err != nil || !rec.Durable {
		return errors.Join(err, protocolError("server_not_durable"))
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	if err = w.sendBody(frame{Op: "file", Bytes: len(body), SHA256: hash, Path: rec.Path}, body); err != nil {
		return err
	}
	ack, err := w.receive()
	if err != nil {
		return err
	}
	if ack.Op != "commit" || ack.SHA256 != hash {
		return protocolError("commit_required")
	}
	if err = p.cleanup(info); err != nil {
		return err
	}
	return w.send(frame{Op: "complete"})
}

type prepared struct {
	root       string
	request    frame
	files      *os.Root
	lock       io.Closer
	quarantine string
}

func prepareDirectories(root string) error {
	if err := disk.PrepareDir(root); err != nil {
		return err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return protocolError("unsafe_root")
	}
	for _, area := range []string{".netops", ".quarantine", "archive"} {
		if err = disk.PrepareDir(filepath.Join(root, area)); err != nil {
			return err
		}
	}
	return nil
}
func prepare(ctx context.Context, root string, f frame) (p *prepared, err error) {
	if err = prepareDirectories(root); err != nil {
		return nil, err
	}
	files, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = files.Close()
		}
	}()
	private, err := store.Open(filepath.Join(root, ".netops"))
	if err != nil {
		return nil, err
	}
	lock, err := private.Lock(ctx, f.File, 4*time.Minute)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = lock.Close()
		}
	}()
	quarantine := filepath.Join(root, ".quarantine", f.File)
	if _, err = os.Lstat(quarantine); err == nil {
		return nil, protocolError("destination_quarantined")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if info, statErr := files.Lstat(f.File); statErr == nil {
		if !info.Mode().IsRegular() {
			return nil, protocolError("unsafe_staging")
		}
		return nil, protocolError("stale_staging")
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	// Only quarantine destinations admitted for this upload. A failed
	// preflight must never authorize Recover to delete pre-existing data.
	if f.Fixed {
		if _, err = disk.WriteFile(ctx, quarantine, []byte(f.Run+"\n")); err != nil {
			return nil, err
		}
	}
	return &prepared{root: root, request: f, files: files, lock: lock, quarantine: quarantine}, nil
}
func (p *prepared) snapshot(ctx context.Context) ([]byte, os.FileInfo, error) {
	file, err := p.files.OpenFile(p.request.File, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maxBytes {
		return nil, nil, protocolError("invalid_file")
	}
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-timer.C:
	}
	body, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || int64(len(body)) != after.Size() {
		return nil, nil, protocolError("unstable_file")
	}
	return body, after, nil
}
func (p *prepared) cleanup(info os.FileInfo) error {
	current, err := p.files.Lstat(p.request.File)
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) || !current.ModTime().Equal(info.ModTime()) || current.Size() != info.Size() {
		return protocolError("staging_changed")
	}
	if err = p.files.Remove(p.request.File); err != nil {
		return err
	}
	if err = disk.SyncDir(p.root); err != nil {
		return err
	}
	if !p.request.Fixed {
		return nil
	}
	if err = os.Remove(p.quarantine); err != nil {
		return err
	}
	return disk.SyncDir(filepath.Dir(p.quarantine))
}

// Client communicates over a borrowed SSH exec channel or local pipe.
type Client struct {
	Stream   io.ReadWriteCloser
	Validate func(Receipt) error
}

// Probe verifies the worker protocol without accessing devices or files.
func (c Client) Probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Stream.Close() })
	defer stop()
	w := wire{r: bufio.NewReaderSize(c.Stream, maxFrame+1), w: c.Stream}
	if e := w.send(frame{Op: "probe"}); e != nil {
		return e
	}
	f, e := w.receive()
	if e == nil && f.Op != "ready" {
		e = protocolError("probe_failed")
	}
	return e
}

// Upload invokes upload exactly once after ready and acknowledges only after a
// matching body is durably committed locally. Failed transactions are not retried.
func (c Client) Upload(ctx context.Context, run, file string, fixed bool, local string, upload func(context.Context) error) (receipt Receipt, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Stream.Close() })
	defer stop()
	w := wire{r: bufio.NewReaderSize(c.Stream, maxFrame+1), w: c.Stream}
	if err = w.startUpload(run, file, fixed); err != nil {
		return receipt, err
	}
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	if err = upload(ctx); err != nil {
		return receipt, err
	}
	if err = w.send(frame{Op: "verify"}); err != nil {
		return receipt, err
	}
	f, err := w.receive()
	if err != nil {
		return receipt, err
	}
	if f.Op != "file" || f.Bytes <= 0 || f.Bytes > maxBytes {
		return receipt, protocolError("invalid_body")
	}
	body := make([]byte, f.Bytes)
	if _, err = io.ReadFull(w.r, body); err != nil {
		return receipt, err
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	if hash != f.SHA256 {
		return receipt, protocolError("digest_mismatch")
	}
	receipt = Receipt{ServerVerified: false, ServerPath: f.Path, SHA256: hash, Bytes: len(body)}
	if c.Validate != nil {
		if err = c.Validate(receipt); err != nil {
			return receipt, err
		}
	}
	receipt.ServerVerified = true
	st, err := store.Open(local)
	if err != nil {
		return receipt, err
	}
	rec, err := st.Write(ctx, file, body)
	receipt.LocalPath, receipt.LocalDurable = rec.Path, rec.Durable
	if err != nil || !rec.Durable {
		return receipt, errors.Join(err, protocolError("local_not_durable"))
	}
	if err = w.send(frame{Op: "commit", SHA256: hash}); err != nil {
		return receipt, err
	}
	f, err = w.receive()
	if err != nil {
		return receipt, err
	}
	if f.Op != "complete" {
		return receipt, protocolError("cleanup_unconfirmed")
	}
	receipt.Cleaned = true
	return receipt, nil
}

// Recover removes an administrator-reviewed staging file and its quarantine.
// The administrator must first stop/settle all device uploads to this root.
func Recover(ctx context.Context, root, file string) error {
	if !leaf(file) || !filepath.IsAbs(root) {
		return protocolError("invalid_file")
	}
	st, e := store.Open(filepath.Join(root, ".netops"))
	if e != nil {
		return e
	}
	lock, e := st.Lock(ctx, file, time.Second)
	if e != nil {
		return e
	}
	defer lock.Close()
	r, e := os.OpenRoot(root)
	if e != nil {
		return e
	}
	defer r.Close()
	marker, e := r.OpenFile(".quarantine/"+file, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return protocolError("quarantine_required")
	}
	info, e := marker.Stat()
	if e != nil || !info.Mode().IsRegular() {
		_ = marker.Close()
		return protocolError("invalid_quarantine")
	}
	body, e := io.ReadAll(io.LimitReader(marker, 512))
	_ = marker.Close()
	if e != nil || !leaf(strings.TrimSpace(string(body))) {
		return protocolError("invalid_quarantine")
	}
	if e = r.Remove(file); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e = r.Remove(".quarantine/" + file); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return errors.Join(disk.SyncDir(root), disk.SyncDir(filepath.Join(root, ".quarantine")))
}

func (w wire) sendBody(f frame, body []byte) error {
	if err := w.send(f); err != nil {
		return err
	}
	n, err := w.w.Write(body)
	if err == nil && n != len(body) {
		err = io.ErrShortWrite
	}
	return err
}
