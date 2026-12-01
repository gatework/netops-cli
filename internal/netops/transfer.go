package netops

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport"
	sshtransport "github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"
	archiveclient "github.com/gatework/netops-cli/internal/archive"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store"
)

type exporter interface {
	Export(ctx context.Context, request driver.Export) (terminal.Receipt, error)
}
type transferResult struct {
	DeviceReported bool                  `json:"device_reported"`
	Receipt        terminal.Receipt      `json:"receipt"`
	Archive        archiveclient.Receipt `json:"archive"`
}

func exportInfo(platform string) (driver.ExportInfo, error) {
	drv, e := vendors.Builtin().Lookup(platform)
	if e != nil {
		return driver.ExportInfo{}, e
	}
	if _, ok := driver.As[driver.Exporter](drv); !ok {
		return driver.ExportInfo{}, failure.New(failure.CodeUnsupported, "export")
	}
	if info, ok := driver.ExportDetails(drv); ok {
		return info, nil
	}
	return driver.ExportInfo{Protocols: []string{"tftp"}, Extension: ".cfg", Kind: "configuration", Format: "binary"}, nil
}
func (r Runtime) archiveChannel(ctx context.Context, root string, s settings, env map[string]string) (io.ReadWriteCloser, error) {
	if !strings.HasPrefix(root, "ssh://") {
		a, b := net.Pipe()
		go func() { defer b.Close(); _ = archiveclient.Serve(ctx, root, b, b) }()
		return a, nil
	}
	u, e := url.Parse(root)
	if e != nil || u.Hostname() == "" || u.User == nil || u.Path == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errUsage
	}
	if _, ok := u.User.Password(); ok {
		return nil, errUsage
	}
	d, e := sshtransport.New(sshtransport.Options{KnownHosts: s.SSH.KnownHosts, HostKeys: sshtransport.Policy(s.SSH.Policy), Jump: s.SSH.Jump})
	if e != nil {
		return nil, e
	}
	port := 22
	if u.Port() != "" {
		addr, e := net.ResolveTCPAddr("tcp", u.Host)
		if e != nil {
			return nil, e
		}
		port = addr.Port
	}
	auth := transport.Auth{Username: u.User.Username(), Password: secret.New(env["NETOPS_ARCHIVE_PASSWORD"]), IdentityFile: env["NETOPS_ARCHIVE_IDENTITY_FILE"], Passphrase: secret.New(env["NETOPS_ARCHIVE_KEY_PASSPHRASE"])}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	return openArchiveWorker(ctx, d, transport.Target{Host: u.Hostname(), Port: port}, auth, quote(s.TFTP.Worker)+" --root "+quote(u.Path), s.Timeout)
}
func (r Runtime) transfer(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, env map[string]string, o options, st *store.Store, result *runResult) error {
	if o.server != "" {
		s.TFTP.Server = o.server
	}
	if o.root != "" {
		s.TFTP.Root = o.root
	}
	if s.TFTP.Server == "" {
		return errUsage
	}
	if o.method == "tftp" && s.TFTP.Root == "" && o.policy == "verified" {
		return errUsage
	}
	// Handshake every verification root before touching any device. A second,
	// transaction-specific channel is opened inside the bounded batch task.
	if o.method == "tftp" && s.TFTP.Root != "" {
		c, e := r.archiveChannel(ctx, s.TFTP.Root, s, env)
		if e != nil {
			return e
		}
		e = archiveclient.Client{Stream: c}.Probe(ctx)
		closeErr := c.Close()
		if e = errors.Join(e, closeErr); e != nil {
			return e
		}
	}
	var mu sync.Mutex
	rep, err := batch.Run(ctx, ds, batch.Options[transferResult]{Workers: s.Parallel, Timeout: 8 * time.Minute, Events: batchEvents[transferResult](r), Task: func(ctx context.Context, dev device.Device) (v transferResult, err error) {
		return r.transferOne(ctx, dev, d, s, env, o, st, &mu, result)

	}, Sink: func(ctx context.Context, x batch.Result[transferResult]) error {
		_, e := st.WriteJSON(ctx, "transfers/"+store.Name(x.Device.ID)+"/receipt.json", x.Value)
		return e
	}})
	result.Batch = rep.Summary()
	result.Success = !rep.Failed() && err == nil
	for _, x := range rep.Results {
		updateTarget(result, x.Device.ID, string(x.State), string(failure.Primary(x.Err)))
	}
	return err
}

func exportRequest(dev device.Device, s settings, env map[string]string, o options, file string) (driver.Export, error) {
	info, err := exportInfo(dev.Platform)
	if err != nil {
		return driver.Export{}, err
	}
	server := s.TFTP.Server
	if o.server != "" {
		server = o.server
	}
	e := driver.Export{Protocol: "tftp", Server: server, File: file, VRF: s.TFTP.VRF, Source: s.TFTP.Source, SourceInterface: s.TFTP.SourceInterface, Timeout: 3 * time.Minute}
	if o.method == "remote" {
		e.Protocol = driver.Protocol(o.protocol)
		e.Username = o.remoteUser
		e.Password = secret.New(env["NETOPS_REMOTE_PASSWORD"])
		e.File = strings.TrimSuffix(o.remotePath, "/") + "/" + file
	}
	if !slices.Contains(info.Protocols, string(e.Protocol)) {
		return e, failure.New(failure.CodeUnsupported, "export: protocol")
	}
	drv, err := vendors.Builtin().Lookup(dev.Platform)
	if err != nil {
		return e, err
	}
	ex, ok := driver.As[driver.Exporter](drv)
	if !ok {
		return e, failure.New(failure.CodeUnsupported, "export")
	}
	_, err = ex.ExportProcedure(e)
	return e, err
}
func validateExports(ds []device.Device, s settings, env map[string]string, o options) error {
	for _, dev := range ds {
		info, e := exportInfo(dev.Platform)
		if o.method == "tftp" && (o.policy == "verified" || info.FixedFile != "") && s.TFTP.Root == "" && o.root == "" {
			return errUsage
		}
		if e != nil {
			return e
		}
		file := "planned" + info.Extension
		if info.FixedFile != "" {
			file = info.FixedFile
		}
		if _, e = exportRequest(dev, s, env, o, file); e != nil {
			return e
		}
	}
	return nil
}

func (r Runtime) transferOne(ctx context.Context, dev device.Device, d ops.Dialer, s settings, env map[string]string, o options, st *store.Store, mu *sync.Mutex, result *runResult) (v transferResult, err error) {
	runID := store.Name(rand.Text() + "-" + dev.ID)
	info, err := exportInfo(dev.Platform)
	if err != nil {
		return v, err
	}
	file := filename(dev, "-"+runID+info.Extension)
	fixed := info.FixedFile != ""
	if fixed {
		file = info.FixedFile
	}
	e, err := exportRequest(dev, s, env, o, file)
	if err != nil {
		return v, err
	}
	perform := func() error {
		op, ce := d.Open(ctx, dev, func(ctx context.Context, session ops.Session) error {
			if o.save {
				if err := session.Save(ctx); err != nil {
					return err
				}
			}
			ex, ok := session.(exporter)
			if !ok {
				return failure.New(failure.CodeUnsupported, "export: session")
			}
			receipt, err := ex.Export(ctx, e)
			v.Receipt = receipt
			v.DeviceReported = err == nil
			return err
		})
		return errors.Join(op, ce)
	}
	if o.method == "remote" || s.TFTP.Root == "" {
		if fixed {
			return v, failure.New(failure.CodeUnsupported, "export: fixed filename needs verification")
		}
		return v, perform()
	}
	channel, err := r.archiveChannel(ctx, s.TFTP.Root, s, env)
	if err != nil {
		return v, err
	}
	defer channel.Close()
	local := filepath.Join(st.Root(), "transfers", store.Name(dev.ID))
	v.Archive, err = (archiveclient.Client{Stream: channel, Validate: func(proof archiveclient.Receipt) error { return validateTransferProof(v.Receipt, proof, file) }}).Upload(ctx, runID, file, fixed, local, perform)
	if v.Archive.LocalDurable {
		rel, e := filepath.Rel(st.Root(), v.Archive.LocalPath)
		if e != nil {
			return v, e
		}
		mu.Lock()
		result.Artifacts = append(result.Artifacts, artifact{Device: dev.ID, Path: filepath.ToSlash(rel), Bytes: v.Archive.Bytes, SHA256: v.Archive.SHA256, Durable: true, Kind: info.Format, Purpose: configurationArtifact})
		mu.Unlock()
	}
	return v, err
}

func validateTransferProof(receipt terminal.Receipt, proof archiveclient.Receipt, file string) error {
	if value := receipt.Values["bytes"]; value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n != proof.Bytes {
			return failure.New(failure.CodeUnconfirmed, "export: bytes").Because("device_server_bytes_mismatch")
		}
	}
	if value := receipt.Values["file"]; value != "" && value != file {
		return failure.New(failure.CodeUnconfirmed, "export: filename").Because("device_destination_mismatch")
	}
	return nil
}
