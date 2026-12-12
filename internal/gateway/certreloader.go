package gateway

import (
	"context"
	"crypto/tls"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

type certReloader struct {
	certFile string
	keyFile  string
	current  atomic.Pointer[tls.Certificate]
	mtime    atomic.Pointer[time.Time]
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{
		certFile: certFile,
		keyFile:  keyFile,
	}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.current.Load(), nil
}

func (r *certReloader) Watch(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.checkAndReload()
		}
	}
}

func (r *certReloader) checkAndReload() {
	info, err := os.Stat(r.certFile)
	if err != nil {
		slog.Warn("stat cert file failed; keeping current cert",
			"path", r.certFile,
			"error", err,
		)
		return
	}

	modTime := info.ModTime()
	if last := r.mtime.Load(); last != nil && modTime.Equal(*last) {
		return
	}

	if err := r.reload(); err != nil {
		slog.Warn("reload cert failed; keeping current cert",
			"path", r.certFile,
			"error", err,
		)
		return
	}

	slog.Info("TLS certificate reloaded",
		"path", r.certFile,
		"mtime", modTime.UTC().Format(time.RFC3339),
	)
}

func (r *certReloader) reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}

	info, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}

	modTime := info.ModTime()
	r.current.Store(&cert)
	r.mtime.Store(&modTime)
	return nil
}
