package archive

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTransactionRetainsServerArchiveAndCleansStaging(t *testing.T) {
	root := t.TempDir()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { defer b.Close(); done <- Serve(context.Background(), root, b, b) }()
	c := Client{Stream: a}
	defer a.Close()
	local := t.TempDir()
	var callbackDone <-chan struct{}
	receipt, err := c.Upload(t.Context(), "run1", "sw.cfg", false, local, func(ctx context.Context) error {
		callbackDone = ctx.Done()
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
			return errors.New("upload callback needs an active deadline")
		}
		return os.WriteFile(filepath.Join(root, "sw.cfg"), []byte("config\n"), 0600)
	})
	select {
	case <-callbackDone:
	default:
		t.Fatal("upload kept the callback context after completion")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.LocalDurable || !receipt.ServerVerified || !receipt.Cleaned {
		t.Fatalf("%+v", receipt)
	}
	if _, err := os.Stat(filepath.Join(root, "sw.cfg")); !os.IsNotExist(err) {
		t.Fatal("staging remains")
	}
	if _, err := os.Stat(receipt.ServerPath); err != nil {
		t.Fatal("server archive missing", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestFixedNameFailedUploadQuarantines(t *testing.T) {
	root := t.TempDir()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { defer b.Close(); done <- Serve(context.Background(), root, b, b) }()
	c := Client{Stream: a}
	_, err := c.Upload(context.Background(), "run1", "running-config.xml", true, t.TempDir(), func(context.Context) error { return context.Canceled })
	a.Close()
	if err == nil {
		t.Fatal("failure not reported")
	}
	<-done
	if _, err := os.Stat(filepath.Join(root, ".quarantine", "running-config.xml")); err != nil {
		t.Fatal("uncertain fixed destination not quarantined", err)
	}
}

func TestVersionMismatchCannotCreateRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	var out bytes.Buffer
	err := Serve(context.Background(), root, strings.NewReader("{\"version\":2,\"op\":\"prepare\",\"run\":\"r\",\"file\":\"x\"}\n"), &out)
	if err == nil {
		t.Fatal("accepted old protocol")
	}
	if _, e := os.Stat(root); !os.IsNotExist(e) {
		t.Fatal("wrong version touched filesystem")
	}
}
func TestWorkerRejectsUnsafeAndStaleDestinations(t *testing.T) {
	for _, kind := range []string{"symlink", "stale"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			outside := filepath.Join(t.TempDir(), "secret")
			if e := os.WriteFile(outside, []byte("private"), 0600); e != nil {
				t.Fatal(e)
			}
			if kind == "symlink" {
				if e := os.Symlink(outside, filepath.Join(root, "test.cfg")); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.WriteFile(filepath.Join(root, "test.cfg"), []byte("old"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			var out bytes.Buffer
			err := Serve(context.Background(), root, strings.NewReader("{\"version\":3,\"op\":\"prepare\",\"run\":\"r\",\"file\":\"test.cfg\",\"fixed\":true}\n"), &out)
			if err == nil || strings.Contains(out.String(), "private") {
				t.Fatalf("%s %v", out.String(), err)
			}
			if err := Recover(t.Context(), root, "test.cfg"); err == nil {
				t.Fatal("failed prepare authorized recovery")
			}
			if _, err := os.Lstat(filepath.Join(root, "test.cfg")); err != nil {
				t.Fatal("pre-existing staging lost", err)
			}
		})
	}
}
func TestClientRejectsDigestMismatchWithoutCommit(t *testing.T) {
	a, b := net.Pipe()
	done := make(chan string, 1)
	go func() {
		defer b.Close()
		r := bufio.NewReader(b)
		_, _ = r.ReadString('\n')
		_, _ = b.Write([]byte("{\"version\":3,\"op\":\"ready\"}\n"))
		_, _ = r.ReadString('\n')
		_, _ = b.Write([]byte("{\"version\":3,\"op\":\"file\",\"bytes\":3,\"sha256\":\"wrong\"}\nbad"))
		line, _ := r.ReadString('\n')
		done <- line
	}()
	_, err := (Client{Stream: a}).Upload(context.Background(), "r", "x.cfg", false, t.TempDir(), func(context.Context) error { return nil })
	_ = a.Close()
	if err == nil {
		t.Fatal("bad hash accepted")
	}
	if line := <-done; line != "" {
		t.Fatal("sent commit for bad digest")
	}
}

func TestRecoverRequiresMarkerBeforeDeletingStaging(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "x.cfg")
	if e := os.WriteFile(path, []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := Recover(context.Background(), root, "x.cfg"); e == nil {
		t.Fatal("recovered without marker")
	}
	if _, e := os.Stat(path); e != nil {
		t.Fatal("deleted unrelated file")
	}
}
func TestClientDoesNotAckDeviceEvidenceMismatch(t *testing.T) {
	root := t.TempDir()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { defer b.Close(); done <- Serve(context.Background(), root, b, b) }()
	receipt, err := (Client{Stream: a, Validate: func(Receipt) error { return errors.New("device byte count mismatch") }}).Upload(context.Background(), "run", "x.cfg", true, t.TempDir(), func(context.Context) error { return os.WriteFile(filepath.Join(root, "x.cfg"), []byte("body"), 0600) })
	_ = a.Close()
	<-done
	if err == nil || receipt.ServerVerified {
		t.Fatal("accepted mismatched device evidence")
	}
	if _, e := os.Stat(filepath.Join(root, ".quarantine", "x.cfg")); e != nil {
		t.Fatal("lost quarantine")
	}
}

func TestFIFOStagingDoesNotBlockWorker(t *testing.T) {
	root := t.TempDir()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { defer b.Close(); done <- Serve(context.Background(), root, b, b) }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := (Client{Stream: a}).Upload(ctx, "r", "fifo.cfg", false, t.TempDir(), func(context.Context) error { return unix.Mkfifo(filepath.Join(root, "fifo.cfg"), 0600) })
	_ = a.Close()
	if err == nil {
		t.Fatal("FIFO accepted")
	}
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("worker accepted FIFO")
		}
	case <-time.After(time.Second):
		f, _ := os.OpenFile(filepath.Join(root, "fifo.cfg"), os.O_RDWR|unix.O_NONBLOCK, 0)
		if f != nil {
			_ = f.Close()
		}
		t.Fatal("worker blocked on FIFO")
	}
}
