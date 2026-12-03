// Package ratelimit is a small token bucket used by public API clients.
package ratelimit

import (
	"context"
	"time"
)

// Limiter allows burst events and then refills at perSecond.
type Limiter struct {
	interval time.Duration
	burst    float64
	tokens   float64
	last     time.Time
	mu       chan struct{}
}

// New returns a limiter. perSecond is the sustained rate. burst is the
// number of events that may run immediately.
func New(perSecond float64, burst int) *Limiter {
	if perSecond <= 0 {
		perSecond = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &Limiter{
		interval: time.Duration(float64(time.Second) / perSecond),
		burst:    float64(burst),
		tokens:   float64(burst),
		last:     time.Now(),
		mu:       make(chan struct{}, 1),
	}
}

func (l *Limiter) lock()   { l.mu <- struct{}{} }
func (l *Limiter) unlock() { <-l.mu }

// Wait blocks until a token is available or ctx is cancelled.
func (l *Limiter) Wait(ctx context.Context) error {
	for {
		l.lock()
		l.refill()
		if l.tokens >= 1 {
			l.tokens--
			l.unlock()
			return nil
		}
		wait := l.interval
		l.unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (l *Limiter) refill() {
	now := time.Now()
	elapsed := now.Sub(l.last)
	if elapsed <= 0 || l.interval <= 0 {
		return
	}
	l.tokens += float64(elapsed) / float64(l.interval)
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.last = now
}
