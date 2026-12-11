package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	maxFileReadBytes = 2 * 1024 * 1024 // 2 MB cap for text preview/editing
	maxListEntries   = 5000            // Guard against huge dirs like node_modules
	quickRootsTTL    = 30 * time.Second
)

type DirEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type DirListResponse struct {
	Path      string     `json:"path"`
	Parent    string     `json:"parent,omitempty"`
	Home      string     `json:"home"`
	Roots     []DirEntry `json:"roots,omitempty"`
	Entries   []DirEntry `json:"entries"`
	Truncated bool       `json:"truncated,omitempty"`
}

type FileEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	IsDir    bool   `json:"is_dir"`
	Size     int64  `json:"size,omitempty"`
	Modified int64  `json:"modified,omitempty"`
}

type FileListResponse struct {
	Path      string      `json:"path"`
	Parent    string      `json:"parent,omitempty"`
	Home      string      `json:"home"`
	Roots     []DirEntry  `json:"roots,omitempty"`
	Entries   []FileEntry `json:"entries"`
	Truncated bool        `json:"truncated,omitempty"`
}

type FileReadResponse struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Content  string `json:"content,omitempty"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
	SHA256   string `json:"sha256,omitempty"`
	Binary   bool   `json:"binary,omitempty"`
	TooLarge bool   `json:"too_large,omitempty"`
	MIME     string `json:"mime,omitempty"`
}

type FileWriteRequest struct {
	Path           string `json:"path"`
	Content        string `json:"content"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	Force          bool   `json:"force,omitempty"`
}

type FileWriteResponse struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
	SHA256   string `json:"sha256"`
}

// checkAllowedPath enforces optional --fs-root boundaries using canonical symlink resolution.
func (s *Server) checkAllowedPath(cleanPath string) error {
	if len(s.allowedRoots) == 0 {
		return nil
	}

	resolved := resolveNearestCanonical(cleanPath)
	for _, root := range s.allowedRoots {
		if isPathWithin(root, resolved) {
			return nil
		}
	}
	return ErrPathForbidden
}

func resolveNearestCanonical(path string) string {
	clean := filepath.Clean(path)
	if eval, err := filepath.EvalSymlinks(clean); err == nil {
		return eval
	}
	// Walk up to nearest existing ancestor so new files inside a symlinked directory
	// are still checked against their real destination.
	cur := clean
	var trailing []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		trailing = append([]string{filepath.Base(cur)}, trailing...)
		cur = parent
		if eval, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{eval}, trailing...)
			return filepath.Join(parts...)
		}
	}
}

func isPathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (s *Server) handleListDirs(w http.ResponseWriter, r *http.Request) {
	home := s.homeDir
	cleanPath := resolvePath(r.URL.Query().Get("path"), home)
	showHidden := parseBoolQuery(r, "hidden")

	if err := s.checkAllowedPath(cleanPath); err != nil {
		writeFSError(w, err)
		return
	}

	dirFile, err := os.Open(cleanPath)
	if err != nil {
		writeFSError(w, err)
		return
	}
	defer dirFile.Close()

	info, err := dirFile.Stat()
	if err != nil {
		writeFSError(w, err)
		return
	}
	if !info.IsDir() {
		writeJSONError(w, http.StatusBadRequest, "path is not a directory")
		return
	}

	type sortableDir struct {
		entry DirEntry
		lower string
	}
	collected := make([]sortableDir, 0, 64)
	truncated := false

	for {
		batch, readErr := dirFile.ReadDir(1024)
		for _, entry := range batch {
			name := entry.Name()
			if !showHidden && strings.HasPrefix(name, ".") {
				continue
			}
			fullPath := filepath.Join(cleanPath, name)
			isDir := entry.IsDir()
			if !isDir && entry.Type()&os.ModeSymlink != 0 {
				if targetInfo, statErr := os.Stat(fullPath); statErr == nil && targetInfo.IsDir() {
					if s.checkAllowedPath(fullPath) == nil {
						isDir = true
					}
				}
			}
			if !isDir {
				continue
			}
			if len(collected) >= maxListEntries {
				truncated = true
				break
			}
			collected = append(collected, sortableDir{
				entry: DirEntry{Name: name, Path: fullPath},
				lower: strings.ToLower(name),
			})
		}
		if truncated || errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			writeFSError(w, readErr)
			return
		}
	}

	sort.Slice(collected, func(i, j int) bool {
		return collected[i].lower < collected[j].lower
	})
	entries := make([]DirEntry, len(collected))
	for i, item := range collected {
		entries[i] = item.entry
	}

	parent := ""
	if cleanPath != "/" {
		candidate := filepath.Dir(cleanPath)
		if s.checkAllowedPath(candidate) == nil {
			parent = candidate
		}
	}

	writeJSON(w, http.StatusOK, DirListResponse{
		Path:      cleanPath,
		Parent:    parent,
		Home:      home,
		Roots:     s.quickRoots(home),
		Entries:   entries,
		Truncated: truncated,
	})
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	home := s.homeDir
	cleanPath := resolvePath(r.URL.Query().Get("path"), home)
	showHidden := parseBoolQuery(r, "hidden")

	if err := s.checkAllowedPath(cleanPath); err != nil {
		writeFSError(w, err)
		return
	}

	dirFile, err := os.Open(cleanPath)
	if err != nil {
		writeFSError(w, err)
		return
	}
	defer dirFile.Close()

	info, err := dirFile.Stat()
	if err != nil {
		writeFSError(w, err)
		return
	}
	if !info.IsDir() {
		writeJSONError(w, http.StatusBadRequest, "path is not a directory")
		return
	}

	type sortableFile struct {
		entry FileEntry
		lower string
	}
	collected := make([]sortableFile, 0, 64)
	truncated := false

	for {
		batch, readErr := dirFile.ReadDir(1024)
		for _, entry := range batch {
			name := entry.Name()
			if !showHidden && strings.HasPrefix(name, ".") {
				continue
			}
			fullPath := filepath.Join(cleanPath, name)

			var statInfo os.FileInfo
			var statErr error
			if entry.Type()&os.ModeSymlink != 0 {
				if s.checkAllowedPath(fullPath) != nil {
					continue
				}
				statInfo, statErr = os.Stat(fullPath)
			} else {
				statInfo, statErr = entry.Info()
			}
			if statErr != nil {
				// Skip broken symlinks or unreadable special entries gracefully.
				continue
			}

			if len(collected) >= maxListEntries {
				truncated = true
				break
			}

			isDir := statInfo.IsDir()
			var size int64
			if !isDir {
				size = statInfo.Size()
			}
			collected = append(collected, sortableFile{
				entry: FileEntry{
					Name:     name,
					Path:     fullPath,
					IsDir:    isDir,
					Size:     size,
					Modified: statInfo.ModTime().Unix(),
				},
				lower: strings.ToLower(name),
			})
		}
		if truncated || errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			writeFSError(w, readErr)
			return
		}
	}

	sort.Slice(collected, func(i, j int) bool {
		if collected[i].entry.IsDir != collected[j].entry.IsDir {
			return collected[i].entry.IsDir
		}
		return collected[i].lower < collected[j].lower
	})
	entries := make([]FileEntry, len(collected))
	for i, item := range collected {
		entries[i] = item.entry
	}

	parent := ""
	if cleanPath != "/" {
		candidate := filepath.Dir(cleanPath)
		if s.checkAllowedPath(candidate) == nil {
			parent = candidate
		}
	}

	writeJSON(w, http.StatusOK, FileListResponse{
		Path:      cleanPath,
		Parent:    parent,
		Home:      home,
		Roots:     s.quickRoots(home),
		Entries:   entries,
		Truncated: truncated,
	})
}

func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request) {
	home := s.homeDir
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if rawPath == "" {
		writeJSONError(w, http.StatusBadRequest, "path is required")
		return
	}

	cleanPath := resolvePath(rawPath, home)
	if err := s.checkAllowedPath(cleanPath); err != nil {
		writeFSError(w, err)
		return
	}

	// Open with O_NONBLOCK so a racing symlink swap to a FIFO never blocks open().
	f, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		writeFSError(w, err)
		return
	}
	defer f.Close()

	// Stat the opened file descriptor directly to avoid Stat->Open TOCTOU races.
	info, err := f.Stat()
	if err != nil {
		writeFSError(w, err)
		return
	}
	if info.IsDir() {
		writeJSONError(w, http.StatusBadRequest, "path is a directory")
		return
	}
	if !info.Mode().IsRegular() {
		writeFSError(w, ErrNotRegularFile)
		return
	}

	baseResp := FileReadResponse{
		Path:     cleanPath,
		Name:     filepath.Base(cleanPath),
		Size:     info.Size(),
		Modified: info.ModTime().Unix(),
	}

	if info.Size() > maxFileReadBytes {
		baseResp.TooLarge = true
		writeJSON(w, http.StatusOK, baseResp)
		return
	}

	data, err := io.ReadAll(io.LimitReader(f, maxFileReadBytes+1))
	if err != nil {
		writeFSError(w, err)
		return
	}
	if len(data) > maxFileReadBytes {
		baseResp.TooLarge = true
		writeJSON(w, http.StatusOK, baseResp)
		return
	}

	if isBinaryContent(data) {
		sampleLen := min(len(data), 8192)
		baseResp.Binary = true
		baseResp.MIME = http.DetectContentType(data[:sampleLen])
		writeJSON(w, http.StatusOK, baseResp)
		return
	}

	sum := sha256.Sum256(data)
	baseResp.Content = string(data)
	baseResp.SHA256 = hex.EncodeToString(sum[:])
	writeJSON(w, http.StatusOK, baseResp)
}

func (s *Server) handleWriteFile(w http.ResponseWriter, r *http.Request) {
	home := s.homeDir
	// Allow up to 2 MB content plus JSON overhead.
	req, ok := decodeJSONBody[FileWriteRequest](w, r, maxFileReadBytes+128*1024, false)
	if !ok {
		return
	}

	rawPath := strings.TrimSpace(req.Path)
	if rawPath == "" {
		writeJSONError(w, http.StatusBadRequest, "path is required")
		return
	}
	contentBytes := []byte(req.Content)
	if len(contentBytes) > maxFileReadBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "file exceeds 2 MB save limit")
		return
	}

	cleanPath := resolvePath(rawPath, home)
	if err := s.checkAllowedPath(cleanPath); err != nil {
		writeFSError(w, err)
		return
	}

	mode := os.FileMode(0o644)

	// Use Lstat to avoid silently replacing symlinks or writing to special files.
	info, err := os.Lstat(cleanPath)
	if err == nil {
		if info.IsDir() {
			writeJSONError(w, http.StatusBadRequest, "path is a directory")
			return
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			writeJSONError(w, http.StatusBadRequest, "cannot overwrite symlink or special file")
			return
		}
		mode = info.Mode().Perm()

		if !req.Force && req.ExpectedSHA256 != "" {
			if info.Size() > maxFileReadBytes {
				writeJSONError(w, http.StatusConflict, "file has changed on disk since it was opened")
				return
			}
			currentHex, hashErr := hashFileSHA256(cleanPath)
			if hashErr != nil {
				writeFSError(w, hashErr)
				return
			}
			if currentHex != req.ExpectedSHA256 {
				writeJSONError(w, http.StatusConflict, "file has changed on disk since it was opened")
				return
			}
		}
	} else if os.IsNotExist(err) {
		if !req.Force && req.ExpectedSHA256 != "" {
			writeJSONError(w, http.StatusConflict, "file was deleted on disk since it was opened")
			return
		}
	} else {
		writeFSError(w, err)
		return
	}

	dir := filepath.Dir(cleanPath)
	tmpFile, err := os.CreateTemp(dir, ".runnel-bridge-save-*")
	if err != nil {
		writeFSError(w, err)
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(contentBytes); err != nil {
		_ = tmpFile.Close()
		writeFSError(w, err)
		return
	}
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		writeFSError(w, err)
		return
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		writeFSError(w, err)
		return
	}
	if err := tmpFile.Close(); err != nil {
		writeFSError(w, err)
		return
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		writeFSError(w, err)
		return
	}
	cleanupTmp = false

	newSum := sha256.Sum256(contentBytes)
	var modTime int64
	if updatedInfo, statErr := os.Stat(cleanPath); statErr == nil {
		modTime = updatedInfo.ModTime().Unix()
	}

	writeJSON(w, http.StatusOK, FileWriteResponse{
		Path:     cleanPath,
		Size:     int64(len(contentBytes)),
		Modified: modTime,
		SHA256:   hex.EncodeToString(newSum[:]),
	})
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFileReadBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxFileReadBytes {
		return "", nil
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) quickRoots(home string) []DirEntry {
	if len(s.allowedRoots) > 0 {
		roots := make([]DirEntry, 0, len(s.allowedRoots))
		for _, r := range s.allowedRoots {
			name := filepath.Base(r)
			if r == home {
				name = "Home"
			}
			roots = append(roots, DirEntry{Name: name, Path: r})
		}
		return roots
	}

	readCache := func() ([]DirEntry, bool) {
		s.rootsCacheMu.Lock()
		defer s.rootsCacheMu.Unlock()
		if time.Since(s.rootsCachedAt) < quickRootsTTL && s.cachedQuickRoots != nil {
			out := make([]DirEntry, len(s.cachedQuickRoots))
			copy(out, s.cachedQuickRoots)
			return out, true
		}
		return nil, false
	}

	if cached, ok := readCache(); ok {
		return cached
	}

	// Perform blocking filesystem mount scans outside rootsCacheMu so cache readers
	// are not stalled by slow network mounts.
	s.rootsRefreshMu.Lock()
	defer s.rootsRefreshMu.Unlock()

	if cached, ok := readCache(); ok {
		return cached
	}

	roots := discoverQuickRoots(home)
	s.rootsCacheMu.Lock()
	s.cachedQuickRoots = roots
	s.rootsCachedAt = time.Now()
	s.rootsCacheMu.Unlock()

	out := make([]DirEntry, len(roots))
	copy(out, roots)
	return out
}

func discoverQuickRoots(home string) []DirEntry {
	return discoverQuickRootsForOS(runtime.GOOS, home, "/Volumes", []string{"/mnt", "/media"}, "/srv")
}

func discoverQuickRootsForOS(goos, home, volumesDir string, mountDirs []string, srvDir string) []DirEntry {
	roots := make([]DirEntry, 0, 6)
	seen := make(map[string]bool)
	addRoot := func(name, path string) {
		clean := filepath.Clean(path)
		if clean == "" || seen[clean] {
			return
		}
		seen[clean] = true
		roots = append(roots, DirEntry{Name: name, Path: clean})
	}

	if home != "" {
		addRoot("Home", home)
	}

	switch goos {
	case "darwin":
		if volumesDir != "" {
			if vols, err := os.ReadDir(volumesDir); err == nil {
				for _, v := range vols {
					name := v.Name()
					if strings.HasPrefix(name, ".") {
						continue
					}
					full := filepath.Join(volumesDir, name)
					// Skip symlink pointing to "/" (typically Macintosh HD).
					if resolved, err := filepath.EvalSymlinks(full); err == nil && resolved == "/" {
						continue
					}
					if info, err := os.Stat(full); err == nil && info.IsDir() {
						addRoot(name, full)
					}
				}
			}
		}
	default:
		// Linux & other Unix servers: expose /, /srv (if present), and mounted subdirs under /mnt and /media.
		addRoot("Root", "/")
		if srvDir != "" {
			if info, err := os.Stat(srvDir); err == nil && info.IsDir() {
				addRoot("srv", srvDir)
			}
		}
		for _, base := range mountDirs {
			entries, err := os.ReadDir(base)
			if err != nil {
				continue
			}
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") {
					continue
				}
				full := filepath.Join(base, name)
				info, err := os.Stat(full)
				if err != nil || !info.IsDir() {
					continue
				}
				// Skip empty mountpoints in O(1) without reading entire directory trees.
				if isDirEmpty(full) {
					continue
				}
				addRoot(name, full)
			}
		}
	}

	return roots
}

func isDirEmpty(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	return err == io.EOF && len(names) == 0
}
