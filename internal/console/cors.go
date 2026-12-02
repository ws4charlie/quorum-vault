package console

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/ws4charlie/quorum-vault/internal/weborigin"
)

// ParseOrigins checks the comma separated list of console origins (QV_CONSOLE_ORIGINS). Each must be exactly scheme://host[:port] in the form a
// browser sends (weborigin.Check): no wildcard, path, query, fragment or userinfo; https, or http on a loopback host only when allowLoopbackHTTP
// (QV_ENV dev or test). One bad entry is an error, so a mistake stops the start instead of widening or dropping the list.
func ParseOrigins(list string, allowLoopbackHTTP bool) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, o := range strings.Split(list, ",") {
		if o = strings.TrimSpace(o); o == "" {
			continue
		}
		if strings.Contains(o, "*") {
			return nil, fmt.Errorf("console origin %q: no wildcard", o)
		}
		if err := weborigin.Check(o, allowLoopbackHTTP); err != nil {
			return nil, fmt.Errorf("console origin: %w", err)
		}
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	return out, nil
}

var methodAllowed = map[string]bool{http.MethodGet: true, http.MethodPost: true, http.MethodDelete: true}

const (
	corsMethods = "GET, POST, DELETE"
	corsHeaders = "Authorization, Content-Type, Idempotency-Key"
)

// cors is the browser permission of /console/v1, and of nothing else: an origin in the list gets its own value echoed (never "*", never credentials),
// with Vary: Origin. Preflights are answered here. An origin not in the list gets no header at all, so the browser refuses the reply.
func cors(origins []string, next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range origins {
		allowed[o] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			if !allowed[origin] || !methodAllowed[r.Header.Get("Access-Control-Request-Method")] || !headersAllowed(r.Header.Get("Access-Control-Request-Headers")) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Methods", corsMethods)
			h.Set("Access-Control-Allow-Headers", corsHeaders)
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if allowed[origin] {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Retry-After")
		}
		next.ServeHTTP(w, r)
	})
}

func headersAllowed(req string) bool {
	if strings.TrimSpace(req) == "" {
		return true
	}
	ok := map[string]bool{}
	for _, x := range strings.Split(corsHeaders, ",") {
		ok[strings.ToLower(strings.TrimSpace(x))] = true
	}
	for _, x := range strings.Split(req, ",") {
		if !ok[strings.ToLower(strings.TrimSpace(x))] {
			return false
		}
	}
	return true
}
