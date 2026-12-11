package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	authMaxFailures   = 10
	authFailureWindow = 1 * time.Minute
	authLockoutPeriod = 1 * time.Minute
)

func generateToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type ipAuthState struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

type authRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*ipAuthState
	lastGC  time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		entries: make(map[string]*ipAuthState),
		lastGC:  time.Now(),
	}
}

func (l *authRateLimiter) isBlocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.entries[ip]
	if !ok {
		return false
	}
	return now.Before(st.lockedUntil)
}

func (l *authRateLimiter) recordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastGC) > 5*time.Minute {
		for k, v := range l.entries {
			if now.After(v.lockedUntil) && now.Sub(v.windowStart) > authFailureWindow {
				delete(l.entries, k)
			}
		}
		l.lastGC = now
	}

	st, ok := l.entries[ip]
	if !ok || now.Sub(st.windowStart) > authFailureWindow {
		l.entries[ip] = &ipAuthState{failures: 1, windowStart: now}
		return
	}
	st.failures++
	if st.failures >= authMaxFailures {
		st.lockedUntil = now.Add(authLockoutPeriod)
		st.failures = 0
		st.windowStart = now
	}
}

func (l *authRateLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

func requireAuth(token string, allowQueryToken bool, next http.Handler) http.Handler {
	expected := []byte(token)
	limiter := newAuthRateLimiter()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		now := time.Now()
		if limiter.isBlocked(ip, now) {
			w.Header().Set("Retry-After", "60")
			writeJSONError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}

		provided := extractToken(r, allowQueryToken)
		if len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), expected) != 1 {
			limiter.recordFailure(ip, now)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		limiter.recordSuccess(ip)
		next.ServeHTTP(w, r)
	})
}

func extractToken(r *http.Request, allowQueryToken bool) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if allowQueryToken {
		return strings.TrimSpace(r.URL.Query().Get("token"))
	}
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
