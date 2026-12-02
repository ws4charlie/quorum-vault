package console

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Limits are the per-caller rates of /console/v1, per minute: reads (GET) and writes (every other method).
type Limits struct {
	ReadsPerMin  int
	WritesPerMin int
}

// DefaultLimits are 60 reads and 10 writes a minute. A limit below 1 is refused at start (ValidLimits): there is no "off".
var DefaultLimits = Limits{ReadsPerMin: 60, WritesPerMin: 10}

// limiter is a token bucket per (caller, class): it holds up to a minute's worth of calls and refills evenly. State is in memory and per process: with
// several replicas the effective rate is the sum, which is the intended order of magnitude (a console page, not abuse control; the ingress does that).
type limiter struct {
	now func() time.Time
	mu  sync.Mutex
	b   map[string]*bucket
	n   int // calls since the last sweep
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newLimiter(now func() time.Time) *limiter { return &limiter{now: now, b: map[string]*bucket{}} }

// take spends one token of sub's bucket in class (perMin tokens a minute). When there is none it reports how long until there is.
func (l *limiter) take(sub string, write bool, perMin int) (ok bool, retry time.Duration) {
	key := sub + "\x00r"
	if write {
		key = sub + "\x00w"
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n++; l.n%1024 == 0 { // drop buckets that have been full for a minute, so the map follows the callers of the last minutes
		for k, b := range l.b {
			if now.Sub(b.at) > 2*time.Minute {
				delete(l.b, k)
			}
		}
	}
	b := l.b[key]
	if b == nil {
		b = &bucket{tokens: float64(perMin), at: now}
		l.b[key] = b
	}
	rate := float64(perMin) / 60 // tokens per second
	b.tokens = math.Min(float64(perMin), b.tokens+now.Sub(b.at).Seconds()*rate)
	b.at = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / rate * float64(time.Second))
}

// limitError is the 429 with Retry-After in whole seconds, at least 1.
func limitError(retry time.Duration) *Error {
	secs := int(math.Ceil(retry.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return &Error{Status: http.StatusTooManyRequests, Code: CodeRateLimited, Message: "too many requests; retry after " + strconv.Itoa(secs) + " s", Header: http.Header{"Retry-After": {strconv.Itoa(secs)}}}
}
