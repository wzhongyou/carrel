package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/wzhongyou/carrel/types"
)

// BuiltinFilePolicy returns a policy protecting sensitive files and enforcing workspace boundaries.
func BuiltinFilePolicy(workspace string) *BasePolicy {
	p := NewBasePolicy("file", "builtin")

	sensitivePatterns := []struct {
		pattern string
		match   func(string, string) bool
		reason  string
	}{
		{".env", isFileNamed, "env files may contain secrets"},
		{".env.*", isFileNamed, "env files may contain secrets"},
		{"*.env", isFileNamed, "env files may contain secrets"},
		{".git/config", containsPath, "git config modification can alter repo behavior"},
		{".git/hooks/", containsPath, "git hooks can execute arbitrary code"},
		{"/var/run/docker.sock", containsPath, "Docker socket access equals host root"},
	}

	for _, sp := range sensitivePatterns {
		sp := sp
		p.AddRule(PolicyRule{
			ID:     "file-deny-sensitive-" + sanitizePathID(sp.pattern),
			Effect: types.Deny,
			Reason: sp.reason + " (" + sp.pattern + ")",
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionFile || a.File == nil {
					return false
				}
				return sp.match(a.File.Path, sp.pattern)
			},
		})
	}

	// ── Workspace boundary enforcement ───────────────────────────
	if workspace != "" {
		cleanWS := filepath.Clean(workspace)

		p.AddRule(PolicyRule{
			ID:     "file-allow-workspace-read",
			Effect: types.Allow,
			Reason: "reading within workspace is allowed",
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionFile || a.File == nil {
					return false
				}
				if a.File.Op != types.FileRead && a.File.Op != types.FileList && a.File.Op != types.FileStat {
					return false
				}
				return isWithinWorkspace(a.File.Path, cleanWS)
			},
		})

		p.AddRule(PolicyRule{
			ID:     "file-allow-workspace-write",
			Effect: types.Allow,
			Reason: "writing within workspace is allowed",
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionFile || a.File == nil {
					return false
				}
				if a.File.Op != types.FileWrite && a.File.Op != types.FileCreate &&
					a.File.Op != types.FileDelete && a.File.Op != types.FileRename {
					return false
				}
				return isWithinWorkspace(a.File.Path, cleanWS)
			},
		})

		p.AddRule(PolicyRule{
			ID:     "file-ask-outside-workspace",
			Effect: types.Ask,
			Reason: "accessing files outside the workspace requires approval",
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionFile || a.File == nil {
					return false
				}
				return !isWithinWorkspace(a.File.Path, cleanWS)
			},
		})
	}

	return p
}

func isFileNamed(path, pattern string) bool {
	base := filepath.Base(path)

	// Pattern "prefix.*" matches "prefix.production", "prefix.local", etc.
	if strings.HasSuffix(pattern, ".*") {
		prefix := strings.TrimSuffix(pattern, ".*")
		return strings.HasPrefix(base, prefix+".")
	}

	// Pattern "*.suffix" matches "app.suffix", "config.suffix", etc.
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(base, suffix)
	}

	// Pattern without dot — match suffix
	if strings.HasPrefix(pattern, "*") && !strings.Contains(pattern[1:], ".") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(base, suffix)
	}

	return base == pattern
}

func containsPath(path, pattern string) bool {
	cleanPath := filepath.Clean(path)
	if strings.HasPrefix(pattern, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			pattern = filepath.Join(home, pattern[2:])
		}
	}
	return strings.HasPrefix(cleanPath, filepath.Clean(pattern)) ||
		cleanPath == filepath.Clean(pattern)
}

func isWithinWorkspace(path, workspace string) bool {
	if workspace == "" {
		return false
	}

	cleanPath := filepath.Clean(path)
	cleanWS := filepath.Clean(workspace)

	if !filepath.IsAbs(cleanPath) {
		cleanPath = filepath.Join(cleanWS, cleanPath)
	}

	resolved, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		resolved = cleanPath
	}

	resolvedWS, err := filepath.EvalSymlinks(cleanWS)
	if err != nil {
		resolvedWS = cleanWS
	}

	return strings.HasPrefix(resolved, resolvedWS+string(filepath.Separator)) ||
		resolved == resolvedWS
}

func sanitizePathID(path string) string {
	id := strings.ReplaceAll(path, "/", "-")
	id = strings.ReplaceAll(id, ".", "-")
	id = strings.ReplaceAll(id, "~", "home-")
	id = strings.ReplaceAll(id, "*", "star-")
	id = strings.ReplaceAll(id, "--", "-")
	return strings.Trim(id, "-")
}
