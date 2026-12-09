package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

// ServerConfig configures the data-plane listeners.
type ServerConfig struct {
	HTTPAddr          string        // plaintext HTTP/1.1 + h2c; "" disables
	HTTPSAddr         string        // TLS (SNI from the router snapshot); "" disables
	ShutdownTimeout   time.Duration // graceful drain budget (default 30s)
	ReadHeaderTimeout time.Duration // default 10s
	IdleTimeout       time.Duration // default 120s
	// OnDrain, when set, runs as soon as Run is told to stop and before the
	// listeners close, e.g. to fail readiness while in-flight requests drain.
	OnDrain func()
}

// Server runs the HTTP and HTTPS data-plane listeners.
type Server struct {
	cfg     ServerConfig
	handler *Handler

	mu        sync.Mutex
	httpSrv   *http.Server
	httpsSrv  *http.Server
	httpLn    net.Listener
	httpsLn   net.Listener
	serveErrs chan error
}

// NewServer wraps base; an HTTPS copy of the handler is derived from it.
func NewServer(cfg ServerConfig, base *Handler) *Server {
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 30 * time.Second
	}
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	return &Server{cfg: cfg, handler: base, serveErrs: make(chan error, 2)}
}

// Start binds the listeners and serves in the background. If any listener
// fails to bind, the ones already started are closed again so a failed Start
// leaves nothing running.
func (s *Server) Start() (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	errc := s.serveErrs
	defer func() {
		if err == nil {
			return
		}
		if s.httpSrv != nil {
			_ = s.httpSrv.Close()
			// Serve may not have tracked the listener yet; release the
			// port synchronously.
			_ = s.httpLn.Close()
		}
		s.httpSrv, s.httpLn = nil, nil
		// The closed server reports on errc; start a retried Start clean.
		s.serveErrs = make(chan error, 2)
	}()
	if s.cfg.HTTPAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.HTTPAddr)
		if err != nil {
			return err
		}
		h := s.handler.ForProtocol(router.ProtoHTTP)
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		s.httpLn = ln
		s.httpSrv = &http.Server{Handler: h, Protocols: &protos,
			ReadHeaderTimeout: s.cfg.ReadHeaderTimeout, IdleTimeout: s.cfg.IdleTimeout}
		srv := s.httpSrv
		go func() { errc <- ignoreClosed(srv.Serve(ln)) }()
	}
	if s.cfg.HTTPSAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.HTTPSAddr)
		if err != nil {
			return err
		}
		h := s.handler.ForProtocol(router.ProtoHTTPS)
		table := s.handler.Table
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return table.Load().Certificate(hello.ServerName)
			},
		}
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetHTTP2(true)
		s.httpsLn = ln
		s.httpsSrv = &http.Server{Handler: h, Protocols: &protos, TLSConfig: tlsCfg,
			ReadHeaderTimeout: s.cfg.ReadHeaderTimeout, IdleTimeout: s.cfg.IdleTimeout}
		srv := s.httpsSrv
		go func() { errc <- ignoreClosed(srv.Serve(tls.NewListener(ln, tlsCfg))) }()
	}
	return nil
}

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// HTTPAddr returns the bound plaintext address ("" when disabled).
func (s *Server) HTTPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// HTTPSAddr returns the bound TLS address ("" when disabled).
func (s *Server) HTTPSAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.httpsLn == nil {
		return ""
	}
	return s.httpsLn.Addr().String()
}

// Shutdown stops accepting connections and drains in-flight requests.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srvs := []*http.Server{s.httpSrv, s.httpsSrv}
	s.mu.Unlock()
	var errs []error
	for _, srv := range srvs {
		if srv != nil {
			errs = append(errs, srv.Shutdown(ctx))
		}
	}
	return errors.Join(errs...)
}

// Run starts the server, blocks until ctx is done (or a listener fails) and
// then drains for up to ShutdownTimeout.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Start(); err != nil {
		return err
	}
	s.mu.Lock()
	errc := s.serveErrs
	s.mu.Unlock()
	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	if s.cfg.OnDrain != nil {
		s.cfg.OnDrain()
	}
	sctx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
	defer cancel()
	return errors.Join(runErr, s.Shutdown(sctx))
}
