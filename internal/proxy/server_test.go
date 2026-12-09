package proxy

import (
	"net"
	"testing"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/pkg/bprg"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// If the HTTPS listener cannot bind, Start must not leave the already
// started plaintext listener serving in the background.
func TestServerStartCleansUpOnHTTPSBindFailure(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	httpAddr := freeAddr(t)
	h := NewHandler(router.NewTable(bprg.NewPartitionedRegistry(0)), NewHTTPTransportFactory(), observability.NewRegistry())
	s := NewServer(ServerConfig{HTTPAddr: httpAddr, HTTPSAddr: busy.Addr().String()}, h)
	if err := s.Start(); err == nil {
		t.Fatal("Start succeeded with the HTTPS port taken")
	}
	if a := s.HTTPAddr(); a != "" {
		t.Fatalf("HTTP listener still registered at %s", a)
	}
	ln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		t.Fatalf("HTTP port still held after failed Start: %v", err)
	}
	_ = ln.Close()
}
