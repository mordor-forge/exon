//go:build unix

package proxy

import (
	"io"
	"os"
	"syscall"
)

// socketsAreFiles says whether a socket can be read and peeked at through its
// descriptor. Both functions here rely on it not to block, as package net sets
// up all of its sockets.
const socketsAreFiles = true

// socketRead reads once, or reports that nothing is there.
func socketRead(fd uintptr, p []byte) (n int, err error, blocked bool) {
	for {
		n, err = syscall.Read(int(fd), p)
		switch {
		case err == syscall.EINTR:
		case err == syscall.EAGAIN:
			return 0, nil, true
		case err != nil:
			return 0, os.NewSyscallError("read", err), false
		case n == 0:
			return 0, io.EOF, false
		default:
			return n, nil, false
		}
	}
}

// socketReadable reports whether a read would return at once, with bytes, the
// end or an error. It takes nothing.
func socketReadable(raw syscall.RawConn) bool {
	if raw == nil {
		return false
	}
	readable := false
	err := raw.Control(func(fd uintptr) {
		var b [1]byte
		err := error(syscall.EINTR)
		for err == syscall.EINTR {
			_, _, err = syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK)
		}
		readable = err != syscall.EAGAIN
	})
	return readable || err != nil
}
