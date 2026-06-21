// Package fs provides filesystem utilities for path normalization,
// symlink checking, anti-escape validation, and file change journaling.
package fs

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// NormalizePath performs full path normalization for security checking.
// Steps: Clean → Abs → EvalSymlinks → verify within root.
func NormalizePath(path, cwd, workspace string) (string, error) {
	// Clean the path
	path = filepath.Clean(path)

	// Make absolute if relative
	if !filepath.IsAbs(path) {
		if cwd != "" {
			path = filepath.Join(cwd, path)
		} else if workspace != "" {
			path = filepath.Join(workspace, path)
		} else {
			return "", fmt.Errorf("fs: cannot resolve relative path without cwd or workspace")
		}
	}

	// Resolve symlinks
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Path doesn't exist yet (e.g., for create/write ops)
			// Check the parent directory
			parent := filepath.Dir(path)
			resolvedParent, err := filepath.EvalSymlinks(parent)
			if err != nil {
				// Parent doesn't exist either — use cleaned abs path
				return filepath.Abs(path)
			}
			return filepath.Join(resolvedParent, filepath.Base(path)), nil
		}
		return "", fmt.Errorf("fs: failed to resolve path %s: %w", path, err)
	}

	return resolved, nil
}

// IsWithinRoot checks if a path is within an allowed root directory.
// Both symlink-resolved paths should be passed for accurate checking.
func IsWithinRoot(path, root string) bool {
	cleanPath := filepath.Clean(path)
	cleanRoot := filepath.Clean(root)

	return strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator)) ||
		cleanPath == cleanRoot
}

// CheckSymlinkEscape checks if a symlink at the given path escapes the root.
// Returns the target path and whether it escapes.
func CheckSymlinkEscape(symlinkPath, root string) (target string, escapes bool, err error) {
	target, err = os.Readlink(symlinkPath)
	if err != nil {
		return "", false, err
	}

	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(symlinkPath), target)
	}

	target, err = filepath.EvalSymlinks(symlinkPath)
	if err != nil {
		return target, false, err
	}

	escapes = !IsWithinRoot(target, root)
	return target, escapes, nil
}

// ValidatePath performs all security checks on a path for a given operation.
func ValidatePath(path, cwd, workspace string, op string) error {
	normalized, err := NormalizePath(path, cwd, workspace)
	if err != nil {
		return fmt.Errorf("fs: path normalization failed: %w", err)
	}

	if workspace != "" {
		if !IsWithinRoot(normalized, workspace) {
			return fmt.Errorf("fs: path %s (resolved: %s) is outside workspace %s", path, normalized, workspace)
		}
	}

	_ = op // reserved for future op-specific checks
	return nil
}

// IsSensitivePath checks if a path matches known sensitive patterns.
func IsSensitivePath(path string) (sensitive bool, reason string) {
	cleanPath := filepath.Clean(path)
	base := filepath.Base(cleanPath)

	// .env files
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true, "env file may contain secrets"
	}

	// Git internals
	if strings.Contains(cleanPath, string(filepath.Separator)+".git"+string(filepath.Separator)+"hooks") {
		return true, "git hooks directory"
	}
	if strings.HasSuffix(cleanPath, string(filepath.Separator)+".git"+string(filepath.Separator)+"config") {
		return true, "git config file"
	}

	// Credential directories
	sensitiveDirs := []string{
		".ssh", ".aws", ".gnupg", ".docker", ".kube", ".config/gcloud",
		".config/gh", ".config/doctl",
	}
	home, err := os.UserHomeDir()
	if err == nil {
		for _, sd := range sensitiveDirs {
			sensitivePath := filepath.Join(home, sd)
			if strings.HasPrefix(cleanPath, sensitivePath+string(filepath.Separator)) || cleanPath == sensitivePath {
				return true, fmt.Sprintf("credential directory: %s", sd)
			}
		}
	}

	// Docker socket
	if cleanPath == "/var/run/docker.sock" || strings.Contains(cleanPath, "docker.sock") {
		return true, "Docker socket"
	}

	return false, ""
}

// FileJournal records file changes during a session for rollback capability.
type FileJournal struct {
	changes []FileChangeEntry
}

// FileChangeEntry records a single file change.
type FileChangeEntry struct {
	Op       string // create, modify, delete, rename
	Path     string
	OldPath  string
	Size     int64
	Hash     string
	Backup   []byte // content backup for rollback (small files only)
}

// NewFileJournal creates a new file journal.
func NewFileJournal() *FileJournal {
	return &FileJournal{}
}

// RecordCreate records a file creation.
func (fj *FileJournal) RecordCreate(path string) {
	fj.changes = append(fj.changes, FileChangeEntry{
		Op:   "create",
		Path: path,
	})
}

// RecordModify records a file modification, optionally backing up the original.
func (fj *FileJournal) RecordModify(path string, originalContent []byte) {
	hash := ""
	if len(originalContent) > 0 {
		h := sha256.Sum256(originalContent)
		hash = fmt.Sprintf("%x", h)
	}
	fj.changes = append(fj.changes, FileChangeEntry{
		Op:     "modify",
		Path:   path,
		Hash:   hash,
		Backup: originalContent,
	})
}

// RecordDelete records a file deletion, backing up the content.
func (fj *FileJournal) RecordDelete(path string, content []byte) {
	fj.changes = append(fj.changes, FileChangeEntry{
		Op:     "delete",
		Path:   path,
		Backup: content,
	})
}

// RecordRename records a file rename.
func (fj *FileJournal) RecordRename(oldPath, newPath string) {
	fj.changes = append(fj.changes, FileChangeEntry{
		Op:      "rename",
		Path:    newPath,
		OldPath: oldPath,
	})
}

// Changes returns all recorded changes.
func (fj *FileJournal) Changes() []FileChangeEntry {
	changes := make([]FileChangeEntry, len(fj.changes))
	copy(changes, fj.changes)
	return changes
}

// Count returns the number of recorded changes.
func (fj *FileJournal) Count() int {
	return len(fj.changes)
}

// Rollback attempts to undo all recorded changes.
// Returns the number of successfully rolled back changes and any error.
func (fj *FileJournal) Rollback() (int, error) {
	rolledBack := 0
	// Rollback in reverse order
	for i := len(fj.changes) - 1; i >= 0; i-- {
		change := fj.changes[i]
		var err error

		switch change.Op {
		case "create":
			err = os.Remove(change.Path)
			if err == nil || os.IsNotExist(err) {
				rolledBack++
			}
		case "modify":
			if change.Backup != nil {
				err = os.WriteFile(change.Path, change.Backup, 0o644)
				if err == nil {
					rolledBack++
				}
			}
		case "delete":
			if change.Backup != nil {
				err = os.WriteFile(change.Path, change.Backup, 0o644)
				if err == nil {
					rolledBack++
				}
			}
		case "rename":
			if change.OldPath != "" {
				err = os.Rename(change.Path, change.OldPath)
				if err == nil {
					rolledBack++
				}
			}
		}

		if err != nil && !os.IsNotExist(err) {
			return rolledBack, fmt.Errorf("fs: rollback failed at %s: %w", change.Path, err)
		}
	}

	return rolledBack, nil
}

// SnapshotFiles creates a hash snapshot of files matching a pattern in a directory.
func SnapshotFiles(dir string) (map[string]string, error) {
	snap := make(map[string]string)
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if strings.Contains(path, ".git/") {
			return nil // skip git internals
		}

		hash, err := hashFile(path)
		if err != nil {
			return nil // skip unreadable files
		}
		rel, _ := filepath.Rel(dir, path)
		snap[rel] = hash
		return nil
	})
	return snap, err
}

// DiffSnapshot compares two snapshots and returns changed/added/removed files.
func DiffSnapshot(before, after map[string]string) (added, modified, removed []string) {
	for path := range after {
		if _, ok := before[path]; !ok {
			added = append(added, path)
		} else if before[path] != after[path] {
			modified = append(modified, path)
		}
	}
	for path := range before {
		if _, ok := after[path]; !ok {
			removed = append(removed, path)
		}
	}
	return
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
