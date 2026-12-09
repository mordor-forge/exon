package router

import (
	"net/http"
	"strings"
)

type matchEntry struct {
	rule    *CompiledRule
	path    PathMatch
	method  string
	headers []HeaderMatch // canonical names
	protos  Protocol
}

func (e *matchEntry) matches(r *http.Request, path string, proto Protocol) bool {
	if e.protos&proto == 0 {
		return false
	}
	if e.method != "" && r.Method != e.method {
		return false
	}
	if !pathMatches(e.path, path) {
		return false
	}
	for _, h := range e.headers {
		vs := r.Header[h.Name]
		if len(vs) == 0 || vs[0] != h.Value {
			return false
		}
	}
	return true
}

func pathMatches(m PathMatch, path string) bool {
	if m.Type == PathExact {
		return path == m.Value
	}
	v := m.Value
	if v == "" || v == "/" {
		return true
	}
	if !strings.HasPrefix(path, v) {
		return false
	}
	if len(path) == len(v) || v[len(v)-1] == '/' {
		return true
	}
	return path[len(v)] == '/'
}

// normalizeHost lowercases and strips the port of a Host header.
func normalizeHost(h string) string {
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	for i := 0; i < len(h); i++ {
		if c := h[i]; c >= 'A' && c <= 'Z' {
			return strings.ToLower(h)
		}
	}
	return h
}

// hostMatches implements Gateway API hostname matching ("*.x" matches one or
// more labels to the left of ".x").
func hostMatches(pattern, host string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suf := pattern[1:]
		return len(host) > len(suf) && strings.HasSuffix(host, suf)
	}
	return pattern == host
}

// Match finds the highest-precedence rule for r arriving on a listener of
// the given protocol. It is lock-free and allocation-free for lowercase
// hosts.
func (c *CompiledRouter) Match(r *http.Request, proto Protocol) *CompiledRule {
	rule, _ := c.MatchPath(r, proto)
	return rule
}

// MatchPath is Match that also returns the matched path value (needed for
// URLRewrite ReplacePrefixMatch).
func (c *CompiledRouter) MatchPath(r *http.Request, proto Protocol) (*CompiledRule, PathMatch) {
	host := normalizeHost(r.Host)
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	if es, ok := c.exact[host]; ok {
		for _, e := range es {
			if e.matches(r, path, proto) {
				return e.rule, e.path
			}
		}
	}
	for _, wb := range c.wildcard {
		if !hostMatches(wb.pattern, host) {
			continue
		}
		for _, e := range wb.entries {
			if e.matches(r, path, proto) {
				return e.rule, e.path
			}
		}
	}
	for _, e := range c.any {
		if e.matches(r, path, proto) {
			return e.rule, e.path
		}
	}
	return nil, PathMatch{}
}
