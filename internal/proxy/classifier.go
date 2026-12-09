package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// jsonRPCPeekLimit bounds JSON-RPC error inspection.
const jsonRPCPeekLimit = 64 << 10

// classifyHeaders maps response headers to a governor outcome. It sees the
// status code and a Trailers-Only gRPC status (Grpc-Status in the headers).
func classifyHeaders(resp *http.Response, c *router.ClassifierConfig) bprg.Outcome {
	if slices.Contains(c.ErrorStatusCodes, resp.StatusCode) {
		return bprg.OutcomeErr
	}
	if isGRPCError(resp.Header.Get("Grpc-Status"), c) {
		return bprg.OutcomeErr
	}
	return bprg.OutcomeOk
}

// classifyTrailers inspects the gRPC status carried in HTTP trailers, the
// normal (non Trailers-Only) gRPC encoding. Trailers exist only once the
// body has been read to EOF, i.e. in Buffered mode without overflow.
func classifyTrailers(resp *http.Response, c *router.ClassifierConfig) bprg.Outcome {
	if isGRPCError(resp.Trailer.Get("Grpc-Status"), c) {
		return bprg.OutcomeErr
	}
	return bprg.OutcomeOk
}

func isGRPCError(gs string, c *router.ClassifierConfig) bool {
	if gs == "" {
		return false
	}
	code, err := strconv.Atoi(strings.TrimSpace(gs))
	return err == nil && slices.Contains(c.GRPCErrorCodes, code)
}

// isJSONRPCError reports whether a buffered JSON body is a JSON-RPC error
// object (or a batch containing one).
func isJSONRPCError(body []byte) bool {
	if len(body) == 0 || len(body) > jsonRPCPeekLimit {
		return false
	}
	trim := bytes.TrimSpace(body)
	if len(trim) == 0 {
		return false
	}
	type msg struct {
		Error json.RawMessage `json:"error"`
	}
	hasErr := func(m msg) bool {
		e := bytes.TrimSpace(m.Error)
		return len(e) > 0 && !bytes.Equal(e, []byte("null"))
	}
	switch trim[0] {
	case '{':
		var m msg
		return json.Unmarshal(trim, &m) == nil && hasErr(m)
	case '[':
		var ms []msg
		if json.Unmarshal(trim, &ms) != nil {
			return false
		}
		for _, m := range ms {
			if hasErr(m) {
				return true
			}
		}
	}
	return false
}

// isTimeout reports whether err is a network timeout.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isDialError reports whether err happened while establishing the upstream
// connection, i.e. before any request bytes could have been sent.
func isDialError(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return strings.Contains(err.Error(), "connection refused")
}

// isConnRefused reports whether err is a refused TCP connection (the
// upstream host is up but nothing listens: a stopped on-demand backend).
// Timeouts and DNS failures are not.
func isConnRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return !isTimeout(err) && strings.Contains(err.Error(), "connection refused")
}
