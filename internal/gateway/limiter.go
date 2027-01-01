package gateway

import (
	"sync"
	"time"
)

// limiter allows at most limit requests per client in each window. A client
// that goes over is refused until its window ends. It only ever holds
// authenticated clients, so its memory is bounded by the number of keys.
type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    func() time.Time
	m      map[string]*win
}

type win struct {
	start time.Time
	n     int
}

func newLimiter(limit int, window time.Duration, now func() time.Time) *limiter {
	return &limiter{limit: limit, window: window, now: now, m: map[string]*win{}}
}

// allow reports whether the client may proceed; if not, it returns how long
// until the client's window ends.
func (l *limiter) allow(client string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	w := l.m[client]
	if w == nil || t.Sub(w.start) >= l.window {
		l.m[client] = &win{start: t, n: 1}
		return true, 0
	}
	if w.n >= l.limit {
		return false, w.start.Add(l.window).Sub(t)
	}
	w.n++
	return true, 0
}
