package netops

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/gatework/net-connector/transport"
	sshtransport "github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/netops/v2/failure"
)

// workerStream owns the authenticated connection for one archive protocol exchange.
type workerStream struct {
	io.Reader
	io.Writer
	close func() error
}

func (s workerStream) Close() error { return s.close() }

func openArchiveWorker(ctx context.Context, d *sshtransport.Dialer, t transport.Target, a transport.Auth, command string, timeout time.Duration) (io.ReadWriteCloser, error) {
	client, root, err := d.Connect(ctx, t, a)
	if err != nil {
		return nil, err
	}
	closeConn := sync.OnceValue(root.Close)
	stop := context.AfterFunc(ctx, func() { _ = closeConn() })
	closeAll := func() error { stop(); return closeConn() }
	setup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timer := context.AfterFunc(setup, func() { _ = closeConn() })
	defer timer()
	s, err := client.NewSession()
	if err != nil {
		_ = closeAll()
		return nil, failure.Wrap(failure.CodeClosed, "archive: channel", err)
	}
	in, err := s.StdinPipe()
	if err != nil {
		_ = closeAll()
		return nil, err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		_ = closeAll()
		return nil, err
	}
	s.Stderr = io.Discard
	if err = s.Start(command); err != nil {
		_ = closeAll()
		return nil, failure.Wrap(failure.CodeProtocol, "archive: start worker", err)
	}
	if !timer() || setup.Err() != nil {
		_ = closeAll()
		return nil, setup.Err()
	}
	return workerStream{Reader: out, Writer: in, close: closeAll}, nil
}
