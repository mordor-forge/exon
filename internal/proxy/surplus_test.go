package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

// surplusUpstream answers each request with its own path and body, and then
// says more than it announced: a whole response that nobody asked for.
func surplusUpstream(t *testing.T, tlsCfg *tls.Config) (host string, requests *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host = ln.Addr().String()
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	t.Cleanup(func() { _ = ln.Close() })
	requests = &atomic.Int64{}
	serve := func(c net.Conn) {
		defer func() { _ = c.Close() }()
		br := bufio.NewReader(c)
		for {
			r, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			requests.Add(1)
			own := r.URL.Path + " " + string(body)
			if _, err := fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"+
				"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nstolen", len(own), own); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return host, requests
}

// The transport by itself, with bodies larger than its buffer: one that it can
// have again, and one that it can't.
func TestSurplusLeavesLargeBodiesWhole(t *testing.T) {
	const clients, each = 16, 50
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"buffered": func(r io.Reader) io.Reader { return r },
		"stream":   func(r io.Reader) io.Reader { return io.LimitReader(r, 1<<20) },
	} {
		t.Run(name, func(t *testing.T) {
			host, requests := surplusUpstream(t, nil)
			tr, err := newUpstreamTransport(router.TransportConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			var wg sync.WaitGroup
			for c := range clients {
				wg.Go(func() {
					for i := range each {
						path, body := fmt.Sprintf("/%d/%d", c, i), strings.Repeat("x", 20_000)
						req, err := http.NewRequest(http.MethodPost, "http://"+host+path, wrap(strings.NewReader(body)))
						if err != nil {
							t.Error(err)
							return
						}
						req.ContentLength = int64(len(body))
						resp, err := tr.RoundTrip(req)
						if err != nil {
							t.Errorf("%s: %v", path, err)
							continue
						}
						got, err := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						if err != nil || string(got) != path+" "+body {
							t.Errorf("%s: %d bytes, %v", path, len(got), err)
						}
					}
				})
			}
			wg.Wait()
			if n := requests.Load(); n != clients*each {
				t.Errorf("the upstream got %d requests for %d", n, clients*each)
			}
		})
	}
}

// What an upstream sends beyond its response is never the answer to another
// request, and no request fails or runs twice for it.
func TestSurplusOfAnUpstreamAnswersNoOtherRequest(t *testing.T) {
	const clients, each = 32, 50
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	defer cert.Close()
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			pool := &router.BackendPool{ID: "p"}
			var serverCfg *tls.Config
			if scheme == "https" {
				// The surplus is to come along with the response, not in a record of its own.
				serverCfg = &tls.Config{Certificates: cert.TLS.Certificates, DynamicRecordSizingDisabled: true}
				pool.Transport.CAPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw})
			}
			host, requests := surplusUpstream(t, serverCfg)
			pool.Endpoints = []router.Endpoint{{ID: "1", Scheme: scheme, Host: host, Weight: 1}}
			s := newStack(t, singleRule("test/r/0", pool, nil))
			client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: clients}}
			defer client.CloseIdleConnections()
			var wrong, failed atomic.Int64
			var example atomic.Value
			var wg sync.WaitGroup
			for c := range clients {
				wg.Go(func() {
					for i := range each {
						path, body := fmt.Sprintf("/%d/%d", c, i), ""
						method := http.MethodGet
						if i%2 == 1 {
							method, body = http.MethodPost, strings.Repeat("x", 1+i*60)
						}
						req, err := http.NewRequest(method, s.base+path, strings.NewReader(body))
						if err != nil {
							t.Error(err)
							return
						}
						resp, err := client.Do(req)
						if err != nil {
							failed.Add(1)
							example.Store(err.Error())
							continue
						}
						got, err := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						switch {
						case err != nil || resp.StatusCode != http.StatusOK:
							failed.Add(1)
							example.Store(fmt.Sprintf("%s %s: %s, %v", method, path, resp.Status, err))
						case !bytes.Equal(got, []byte(path+" "+body)):
							wrong.Add(1)
						}
					}
				})
			}
			wg.Wait()
			if wrong.Load() > 0 || failed.Load() > 0 {
				t.Errorf("of %d requests %d got what was not their answer and %d failed (%v)", clients*each, wrong.Load(), failed.Load(), example.Load())
			}
			if n := requests.Load(); n != clients*each {
				t.Errorf("the upstream got %d requests for %d", n, clients*each)
			}
		})
	}
}
