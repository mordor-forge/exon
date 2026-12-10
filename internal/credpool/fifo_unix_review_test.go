//go:build unix

package credpool

import (
	"context"
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of the token file is rejected at once: opening it must
// not block waiting for a writer while the slot lock is held.
func TestSecretTokenFileFIFORejected(t *testing.T) {
	e := newEnv()
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "token.json"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	slot := SlotSpec{Name: "file", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: "token.json"}}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{slot}}, BuildOptions{BaseDir: dir}))
	done := make(chan error, 1)
	go func() {
		_, err := p.Acquire(context.Background(), "", 0)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("FIFO token file: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Acquire blocked on a FIFO token file")
	}
}
