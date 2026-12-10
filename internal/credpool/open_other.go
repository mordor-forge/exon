//go:build !unix

package credpool

import (
	"errors"
	"os"
)

// openTokenFile opens path for reading. Without O_NONBLOCK, non-regular
// files are refused before the open (the descriptor is re-checked after).
func openTokenFile(path string) (*os.File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("credpool: token file is not a regular file")
	}
	return os.Open(path)
}
