package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	authMaxFailures   = 10
	authFailureWindow = 1 * time.Minute
	authLockoutPeriod = 1 * time.Minute
	authMaxTrackedIPs = 10000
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
	mu         sync.Mutex
	entries    map[string]*ipAuthState
	maxEntries int
	lastGC     time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		entries:    make(map[string]*ipAuthState),
		maxEntries: authMaxTrackedIPs,
		lastGC:     time.Now(),
	}
}

func (l *authRateLimiter) isBlocked(ip string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.entries[ip]
	if !ok {
		return false, 0
	}
	if !now.Before(st.lockedUntil) {
		return false, 0
	}
	retrySec := int(math.Ceil(st.lockedUntil.Sub(now).Seconds()))
	if retrySec < 1 {
		retrySec = 1
	}
	return true, retrySec
}

func (l *authRateLimiter) gcLocked(now time.Time) {
	for k, v := range l.entries {
		if now.After(v.lockedUntil) && now.Sub(v.windowStart) > authFailureWindow {
			delete(l.entries, k)
		}
	}
	l.lastGC = now
}

func (l *authRateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, v := range l.entries {
		if first || v.windowStart.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.windowStart
			first = false
		}
	}
	if !first {
		delete(l.entries, oldestKey)
	}
}

func (l *authRateLimiter) recordFailure(ip string, now time.Time) (lockedOut bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastGC) > 5*time.Minute {
		l.gcLocked(now)
	}

	st, ok := l.entries[ip]
	if !ok {
		if l.maxEntries > 0 && len(l.entries) >= l.maxEntries {
			l.gcLocked(now)
			if len(l.entries) >= l.maxEntries {
				l.evictOldestLocked()
			}
		}
		l.entries[ip] = &ipAuthState{failures: 1, windowStart: now}
		return false
	}
	if now.Sub(st.windowStart) > authFailureWindow {
		st.failures = 1
		st.windowStart = now
		return false
	}
	st.failures++
	if st.failures >= authMaxFailures {
		st.lockedUntil = now.Add(authLockoutPeriod)
		st.failures = 0
		st.windowStart = now
		return true
	}
	return false
}

func (l *authRateLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

func requireAuth(token string, allowQueryToken, trustProxy bool, next http.Handler) http.Handler {
	expected := []byte(token)
	limiter := newAuthRateLimiter()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, trustProxy)
		now := time.Now()
		if blocked, retryAfter := limiter.isBlocked(ip, now); blocked {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSONError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}

		provided := extractToken(r, allowQueryToken)
		if len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), expected) != 1 {
			if limiter.recordFailure(ip, now) {
				slog.Warn("auth rate limit triggered", "ip", ip, "lockout_seconds", int(authLockoutPeriod.Seconds()))
			}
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

func clientIP(r *http.Request, trustProxy bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if trustProxy {
		peer := net.ParseIP(host)
		if peer != nil && peer.IsLoopback() {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				// Use the right-most non-loopback IP or left-most valid IP provided by local proxy.
				parts := strings.Split(xff, ",")
				for i := len(parts) - 1; i >= 0; i-- {
					cand := strings.TrimSpace(parts[i])
					if parsed := net.ParseIP(cand); parsed != nil {
						if !parsed.IsLoopback() || i == 0 {
							return parsed.String()
						}
					}
				}
			}
			if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
				if parsed := net.ParseIP(xri); parsed != nil {
					return parsed.String()
				}
			}
		}
	}
	return host
}
