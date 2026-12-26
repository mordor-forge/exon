//go:build !unix

package proxy

import (
	"errors"
	"syscall"
)

// socketsAreFiles says whether a socket can be read and peeked at through its
// descriptor. Here it can't, so only what the reader finds before the request
// is written makes a connection unfit.
const socketsAreFiles = false

func socketRead(uintptr, []byte) (n int, err error, blocked bool) {
	return 0, errors.ErrUnsupported, false
}

func socketReadable(syscall.RawConn) bool { return false }
