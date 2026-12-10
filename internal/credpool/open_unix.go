//go:build unix

package credpool

import (
	"os"
	"syscall"
)

// openTokenFile opens path for reading without blocking: opening a FIFO
// for reading would otherwise wait for a writer (under the slot lock)
// before the descriptor can be rejected as non-regular.
func openTokenFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
