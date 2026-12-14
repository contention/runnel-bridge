package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const gzipMinBytes = 512

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
	decided     bool
	compressing bool
	buf         bytes.Buffer
	gz          *gzip.Writer
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.statusCode = code
	g.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200) {
		g.decided = true
		g.compressing = false
		g.ResponseWriter.WriteHeader(code)
	}
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.statusCode = http.StatusOK
		g.wroteHeader = true
	}
	if g.decided {
		if g.compressing {
			return g.gz.Write(p)
		}
		return g.ResponseWriter.Write(p)
	}

	g.buf.Write(p)
	if g.buf.Len() >= gzipMinBytes {
		if err := g.startGzip(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (g *gzipResponseWriter) startGzip() error {
	g.decided = true
	// Respect handlers that already set Content-Encoding.
	if g.Header().Get("Content-Encoding") != "" {
		g.compressing = false
		g.ResponseWriter.WriteHeader(g.statusCode)
		if g.buf.Len() > 0 {
			_, err := g.ResponseWriter.Write(g.buf.Bytes())
			g.buf.Reset()
			return err
		}
		return nil
	}

	g.compressing = true
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.ResponseWriter.WriteHeader(g.statusCode)

	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(g.ResponseWriter)
	g.gz = gz
	if g.buf.Len() > 0 {
		_, err := g.gz.Write(g.buf.Bytes())
		g.buf.Reset()
		return err
	}
	return nil
}

func (g *gzipResponseWriter) Close() {
	if g.compressing && g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
		return
	}
	if !g.decided && g.wroteHeader {
		g.decided = true
		g.ResponseWriter.WriteHeader(g.statusCode)
		if g.buf.Len() > 0 {
			_, _ = g.ResponseWriter.Write(g.buf.Bytes())
			g.buf.Reset()
		}
	}
}

func withGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead ||
			r.Header.Get("Upgrade") != "" ||
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		grw := &gzipResponseWriter{ResponseWriter: w}
		defer grw.Close()
		next.ServeHTTP(grw, r)
	})
}

var (
	ErrPathForbidden  = errors.New("path outside allowed roots")
	ErrNotRegularFile = errors.New("not a regular file")
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeInternalError(w http.ResponseWriter, contextMsg string, err error) {
	slog.Error(contextMsg, "err", err)
	writeJSONError(w, http.StatusInternalServerError, "internal server error")
}

func decodeJSONBody[T any](w http.ResponseWriter, r *http.Request, maxBytes int64, allowEmpty bool) (T, bool) {
	var dst T
	if r.Body == nil {
		if allowEmpty {
			return dst, true
		}
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return dst, false
	}
	if allowEmpty && r.ContentLength == 0 {
		return dst, true
	}

	// Guard against slowloris request bodies while leaving WebSocket upgrades unaffected.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))

	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(&dst); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return dst, true
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return dst, false
		}
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return dst, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return dst, false
	}
	return dst, true
}

func parseBoolQuery(r *http.Request, key string) bool {
	v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key)))
	return v == "1" || v == "true"
}

func writeTmuxError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrTmuxNotInstalled):
		writeJSONError(w, http.StatusServiceUnavailable, "tmux is not installed on this host")
	case errors.Is(err, ErrInvalidName):
		writeJSONError(w, http.StatusBadRequest, "name must be 1-64 characters of letters, digits, '.', '_', or '-' (not '.' or '..')")
	case errors.Is(err, ErrInvalidDir):
		writeJSONError(w, http.StatusBadRequest, "directory does not exist")
	case errors.Is(err, ErrSessionNotFound):
		writeJSONError(w, http.StatusNotFound, "session not found")
	case errors.Is(err, ErrSessionExists):
		writeJSONError(w, http.StatusConflict, "session already exists")
	default:
		writeInternalError(w, "tmux operation failed", err)
	}
}

func writeFSError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrPathForbidden):
		writeJSONError(w, http.StatusForbidden, "path is outside allowed roots")
	case errors.Is(err, ErrNotRegularFile):
		writeJSONError(w, http.StatusBadRequest, "path is not a regular file")
	case os.IsNotExist(err):
		writeJSONError(w, http.StatusNotFound, "not found")
	case os.IsPermission(err):
		writeJSONError(w, http.StatusForbidden, "permission denied")
	default:
		writeInternalError(w, "filesystem operation failed", err)
	}
}

func resolvePath(rawPath, home string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		if home != "" {
			return filepath.Clean(home)
		}
		return "/"
	}
	if rawPath == "~" && home != "" {
		return filepath.Clean(home)
	}
	if strings.HasPrefix(rawPath, "~/") && home != "" {
		return filepath.Clean(filepath.Join(home, rawPath[2:]))
	}
	clean := filepath.Clean(rawPath)
	if !filepath.IsAbs(clean) {
		if abs, err := filepath.Abs(clean); err == nil {
			return abs
		}
	}
	return clean
}

// cleanSubprocessEnv returns os.Environ() with sensitive runneld secrets stripped
// and any extra KEY=VAL entries appended.
func cleanSubprocessEnv(extra ...string) []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+len(extra))
	for _, kv := range raw {
		if strings.HasPrefix(kv, "RUNNELD_TOKEN=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

func isBinaryContent(data []byte) bool {
	sampleLen := len(data)
	if sampleLen > 8192 {
		sampleLen = 8192
	}
	return bytes.IndexByte(data[:sampleLen], 0) >= 0 || !utf8.Valid(data)
}

// truncateUTF8 truncates s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// limitedBuffer captures at most limit bytes written to it and discards any overflow,
// preventing runaway memory allocation from huge subprocess output.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	l.buf.Write(p)
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}
