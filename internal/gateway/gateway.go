package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/anthropics/mcp-gateway/internal/config"
	"github.com/anthropics/mcp-gateway/internal/logging"
	"github.com/anthropics/mcp-gateway/internal/validation"
	"github.com/coder/websocket"
)

const (
	certReloadInterval        = 30 * time.Second
	tlsHandshakeTimeout       = 30 * time.Second
	defaultRequestReadTimeout = 60 * time.Second
	responseWriteTimeout      = 60 * time.Second
	maxRequestHeaderBytes     = 1 << 20
	requestReaderBufSize      = 4096
	maxLoggedSNILen           = 253
)

var (
	errAnsweredWithError   = errors.New("gateway answered with an error response; closing connection")
	errRequestHeadTooLarge = errors.New("request line and headers exceed the size limit")
	errSNIRejected         = errors.New("server name is not one of this gateway's names")
)

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

type Gateway struct {
	config             *config.Config
	tlsConfig          *tls.Config
	server             *http.Server
	ipValidator        *validation.IPValidator
	transport          *http.Transport
	requestReadTimeout time.Duration
}

func New(ctx context.Context, cfg *config.Config) (*Gateway, error) {
	reloader, err := newCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS certificate: %w", err)
	}
	go reloader.Watch(ctx, certReloadInterval)

	ipValidator, err := validation.NewIPValidator(cfg.Upstream.AllowedIPs, cfg.Upstream.DisableIPValidation)
	if err != nil {
		return nil, fmt.Errorf("creating IP validator: %w", err)
	}

	upstreamCAs, err := cfg.LoadUpstreamCAs()
	if err != nil {
		return nil, fmt.Errorf("loading upstream CAs: %w", err)
	}

	var upstreamTLSConfig *tls.Config
	if upstreamCAs != nil {
		upstreamTLSConfig = &tls.Config{
			RootCAs:    upstreamCAs,
			MinVersion: tls.VersionTLS12,
		}
	}

	g := &Gateway{
		config:      cfg,
		ipValidator: ipValidator,
		tlsConfig: &tls.Config{
			GetCertificate: reloader.GetCertificate,
			MinVersion:     tls.VersionTLS13,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if cfg.SNIAllowed(hello.ServerName) {
					return nil, nil
				}
				sni := hello.ServerName
				if len(sni) > maxLoggedSNILen {
					sni = sni[:maxLoggedSNILen]
				}
				logging.FromContext(hello.Context()).Warn(
					"refused inner TLS handshake: the server name is empty, malformed, or not under this gateway's tunnel domain, and is not the full hostname of a route; if this connection should be served, check tunnel_domain in the config file or the -tunnel-domain flag",
					"sni", sni,
					"tunnel_domain", cfg.TunnelDomain,
				)
				return nil, errSNIRejected
			},
		},
		requestReadTimeout: defaultRequestReadTimeout,
	}

	g.transport = &http.Transport{
		DialContext:           g.dialContext,
		TLSClientConfig:       upstreamTLSConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", g.handleHealth)
	mux.HandleFunc("/health", g.handleHealth)
	mux.HandleFunc("/healthcheck", g.handleHealth)
	mux.HandleFunc("/", g.handleWebSocket)

	g.server = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return g, nil
}

func (g *Gateway) ListenAndServe() error {
	return g.server.ListenAndServe()
}

func (g *Gateway) Serve(ln net.Listener) error {
	return g.server.Serve(ln)
}

func (g *Gateway) Shutdown(ctx context.Context) error {
	return g.server.Shutdown(ctx)
}

func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (g *Gateway) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	connID := logging.GenerateID()
	logger := slog.Default().With(
		"connection_id", connID,
		"tunnel_host", r.Host,
	)

	if g.config.LocalTunnelClient {
		if !isLoopbackPeer(r.RemoteAddr) {
			logger.Warn(
				"connection from a non-loopback address, expected only the local tunnel client; check that the ingress network policy is enabled and enforced",
				"peer_addr", r.RemoteAddr,
			)
		}
	} else {
		cfIP := r.Header.Get("Cf-Connecting-Ip")
		cfRay := r.Header.Get("Cf-Ray")
		logger = logger.With(
			"cf_connecting_ip", cfIP,
			"cf_ray_id", cfRay,
		)
		if cfIP == "" {
			logger.Warn("missing Cf-Connecting-Ip header, possible Cloudflare bypass")
		}
	}

	start := time.Now()
	wsConn, err := websocket.Accept(w, r, nil)
	if err != nil {
		logger.Error("failed to accept websocket", "error", err)
		return
	}
	defer func() {
		_ = wsConn.CloseNow()
	}()

	logger.Info("websocket accepted", "duration_ms", time.Since(start).Milliseconds())

	ctx := logging.WithLogger(r.Context(), logger)
	netConn := websocket.NetConn(ctx, wsConn, websocket.MessageBinary)
	g.serveInnerTLS(ctx, netConn)
}

func isLoopbackPeer(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

func (g *Gateway) serveInnerTLS(ctx context.Context, rawConn net.Conn) {
	logger := logging.FromContext(ctx)
	handshakeStart := time.Now()

	tlsConn := tls.Server(rawConn, g.tlsConfig)

	handshakeCtx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	err := tlsConn.HandshakeContext(handshakeCtx)
	cancel()
	if errors.Is(err, errSNIRejected) {
		return
	}
	if err != nil {
		logger.Error("tls handshake failed",
			"error", err,
			"duration_ms", time.Since(handshakeStart).Milliseconds(),
		)
		return
	}
	defer func() {
		_ = tlsConn.Close()
	}()

	sni := tlsConn.ConnectionState().ServerName
	logger = logger.With("sni", sni)
	ctx = logging.WithLogger(ctx, logger)

	if sni == "" {
		logger.Warn("rejecting connection without SNI")
		if err := g.writeErrorResponse(tlsConn, http.StatusBadRequest, "SNI required"); err != nil {
			logger.Error("failed to write error response", "error", err)
		}
		return
	}

	logger.Info("tls handshake complete", "duration_ms", time.Since(handshakeStart).Milliseconds())

	hlr := &headLimitReader{r: tlsConn}
	br := bufio.NewReaderSize(hlr, requestReaderBufSize)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		hlr.limit(maxRequestHeaderBytes + requestReaderBufSize)
		_ = tlsConn.SetReadDeadline(time.Now().Add(g.requestReadTimeout))
		req, err := http.ReadRequest(br)
		_ = tlsConn.SetReadDeadline(time.Time{})
		hlr.unlimit()

		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			if isTimeoutError(err) {
				logger.Info("request read timeout")
				return
			}
			if errors.Is(err, errRequestHeadTooLarge) {
				logger.Warn("rejecting request: request line and headers exceed the size limit",
					"limit_bytes", maxRequestHeaderBytes,
				)
				if err := g.writeErrorResponse(tlsConn, http.StatusRequestHeaderFieldsTooLarge, "Request header fields too large"); err != nil {
					logger.Error("failed to write error response", "error", err)
				}
				return
			}
			logger.Error("failed to read request", "reason", readRequestFailure(err))
			return
		}

		if req.Host != sni {
			logger.Warn("request host does not match SNI", "request_host", req.Host)
			if err := g.writeErrorResponse(tlsConn, http.StatusMisdirectedRequest, "Request host does not match SNI"); err != nil {
				logger.Error("failed to write error response", "error", err)
			}
			return
		}

		var body *handoffBody
		if req.Body != nil && req.Body != http.NoBody {
			req = req.WithContext(ctx)
			req.Trailer = nil
			body = newHandoffBody(req.Body, func() {
				_ = tlsConn.SetReadDeadline(time.Now().Add(g.requestReadTimeout))
			})
			req.Body = body
		}

		dw := &deadlineWriter{Conn: tlsConn, timeout: responseWriteTimeout}
		keepOpen := g.serveRequest(ctx, logger, dw, req, body)

		_ = tlsConn.SetReadDeadline(time.Time{})
		if body != nil {
			_ = body.Close()
		}
		if !keepOpen {
			return
		}
	}
}

func (g *Gateway) serveRequest(ctx context.Context, logger *slog.Logger, conn net.Conn, req *http.Request, body *handoffBody) bool {
	if err := g.proxyRequest(ctx, conn, req); err != nil {
		if !errors.Is(err, errAnsweredWithError) {
			logger.Error("failed to proxy request", "error", err)
		}
		return false
	}

	if body != nil {
		select {
		case <-body.done:
			if !body.complete() {
				logger.Info("closing connection: request body not fully consumed by upstream")
				return false
			}
		case <-ctx.Done():
			return false
		case <-time.After(g.requestReadTimeout):
			logger.Info("closing connection: request body still incomplete after the upstream answered")
			return false
		}
	}

	if req.Close {
		logger.Info("closing connection: request asked for close")
		return false
	}

	return true
}

type handoffBody struct {
	pr     *io.PipeReader
	done   chan struct{}
	sawEOF atomic.Bool
}

func newHandoffBody(src io.Reader, beforeRead func()) *handoffBody {
	pr, pw := io.Pipe()
	hb := &handoffBody{
		pr:   pr,
		done: make(chan struct{}),
	}
	go func() {
		defer close(hb.done)
		_, err := io.Copy(pw, readerFunc(func(p []byte) (int, error) {
			if beforeRead != nil {
				beforeRead()
			}
			return src.Read(p)
		}))
		if err == nil {
			hb.sawEOF.Store(true)
		}
		_ = pw.CloseWithError(err)
	}()
	return hb
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) {
	return f(p)
}

type deadlineWriter struct {
	net.Conn
	timeout time.Duration
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	_ = w.SetWriteDeadline(time.Now().Add(w.timeout))
	n, err := w.Conn.Write(p)
	_ = w.SetWriteDeadline(time.Time{})
	return n, err
}

func (b *handoffBody) Read(p []byte) (int, error) {
	return b.pr.Read(p)
}

func (b *handoffBody) Close() error {
	return b.pr.Close()
}

func (b *handoffBody) complete() bool {
	return b.sawEOF.Load()
}

func (g *Gateway) proxyRequest(ctx context.Context, conn net.Conn, req *http.Request) error {
	start := time.Now()
	logger := logging.FromContext(ctx)
	reqID := logging.GenerateID()
	redactedPath := logging.RedactPath(req.URL.Path)

	logger = logger.With(
		"request_id", reqID,
		"method", req.Method,
		"request_host", req.Host,
		"path", redactedPath,
	)
	logger.Info("request started")

	route := g.config.LookupRoute(req.Host)
	if route == nil {
		logger.Warn("no route for host")
		return g.endWithError(conn, http.StatusBadGateway, "No route configured for host")
	}

	outReq := req.Clone(ctx)
	if route.UseTLS {
		outReq.URL.Scheme = "https"
	} else {
		outReq.URL.Scheme = "http"
	}
	outReq.URL.Host = net.JoinHostPort(route.Host, route.Port)
	outReq.Host = ""
	outReq.RequestURI = ""

	stripHeaders(outReq)

	if g.transport == nil {
		panic("transport is nil")
	}

	resp, err := g.transport.RoundTrip(outReq)
	if err != nil {
		logErr := err
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			logErr = urlErr.Err
		}

		if errors.Is(err, validation.ErrIPValidationFailed) {
			logger.Warn("ip validation blocked request",
				"upstream_host", route.Host,
				"error", logErr,
			)
			return g.endWithError(conn, http.StatusBadGateway, "Upstream connection not allowed")
		}

		var opErr *net.OpError
		if errors.As(err, &opErr) {
			logger.Error("upstream connection failed",
				"upstream_host", route.Host,
				"error", logErr,
			)
			return g.endWithError(conn, http.StatusBadGateway, "Failed to connect to upstream")
		}

		logger.Error("upstream request failed",
			"upstream_host", route.Host,
			"error", logErr,
		)
		return g.endWithError(conn, http.StatusBadGateway, "Failed to reach upstream")
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	resp.Proto = "HTTP/1.1"
	resp.ProtoMajor = 1
	resp.ProtoMinor = 1
	if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		resp.TransferEncoding = []string{"chunked"}
	}

	if err := resp.Write(conn); err != nil {
		return err
	}

	logger.Info("request completed",
		"status", resp.StatusCode,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	return nil
}

func (g *Gateway) endWithError(conn net.Conn, statusCode int, message string) error {
	if err := g.writeErrorResponse(conn, statusCode, message); err != nil {
		return err
	}
	return errAnsweredWithError
}

func (g *Gateway) writeErrorResponse(conn net.Conn, statusCode int, message string) error {
	resp := &http.Response{
		Status:     http.StatusText(statusCode),
		StatusCode: statusCode,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type": {"text/plain"},
			"Connection":   {"close"},
		},
		Body:          io.NopCloser(strings.NewReader(message)),
		ContentLength: int64(len(message)),
	}
	return resp.Write(conn)
}

func (g *Gateway) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", addr, err)
	}

	ip, err := g.ipValidator.ResolveAndValidate(host)
	if err != nil {
		return nil, fmt.Errorf("upstream validation failed: %w", err)
	}

	target := net.JoinHostPort(ip.String(), port)
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, network, target)
}

func stripHeaders(req *http.Request) {
	var connHeaders []string
	for _, v := range req.Header["Connection"] {
		connHeaders = append(connHeaders, parseConnectionHeader(v)...)
	}

	for _, h := range hopByHopHeaders {
		req.Header.Del(h)
	}

	for _, h := range connHeaders {
		req.Header.Del(h)
	}

	for k := range req.Header {
		if strings.HasPrefix(k, "Cf-") {
			req.Header.Del(k)
		}
	}

	req.Header.Del("Cdn-Loop")
	req.Header.Del("Cookie")
}

func parseConnectionHeader(val string) []string {
	if val == "" {
		return nil
	}
	var headers []string
	for _, part := range strings.Split(val, ",") {
		if h := strings.TrimSpace(part); h != "" {
			headers = append(headers, h)
		}
	}
	return headers
}

type headLimitReader struct {
	r      io.Reader
	remain int64
}

func (l *headLimitReader) limit(n int64) {
	l.remain = n
}

func (l *headLimitReader) unlimit() {
	l.remain = -1
}

func (l *headLimitReader) Read(p []byte) (int, error) {
	if l.remain == 0 {
		return 0, errRequestHeadTooLarge
	}
	if l.remain > 0 && int64(len(p)) > l.remain {
		p = p[:l.remain]
	}
	n, err := l.r.Read(p)
	if l.remain > 0 {
		l.remain -= int64(n)
	}
	return n, err
}

func readRequestFailure(err error) string {
	var urlErr *url.Error
	var protoErr textproto.ProtocolError
	switch {
	case errors.As(err, &urlErr):
		return "invalid request target"
	case errors.As(err, &protoErr):
		return "malformed header line"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "connection ended mid-request"
	default:
		return "malformed request"
	}
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}
