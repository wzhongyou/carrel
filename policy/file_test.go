package policy

import (
	"path/filepath"
	"testing"
)

func TestIsWithinWorkspace(t *testing.T) {
	ws := "/home/user/project"

	tests := []struct {
		path     string
		expected bool
	}{
		{"/home/user/project/main.go", true},
		{"/home/user/project/sub/dir/file.txt", true},
		{"/home/user/project", true},
		{"/home/user/other/file.txt", false},
		{"/etc/passwd", false},
		{"/home/user/project/../other/file.txt", false},
	}

	for _, tc := range tests {
		result := isWithinWorkspace(tc.path, ws)
		if result != tc.expected {
			t.Errorf("isWithinWorkspace(%s, %s) = %v, expected %v",
				tc.path, ws, result, tc.expected)
		}
	}
}

func TestIsFileNamed(t *testing.T) {
	tests := []struct {
		path     string
		pattern  string
		expected bool
	}{
		{"/home/user/project/.env", ".env", true},
		{"/home/user/project/.env.production", ".env.*", true},
		{"/home/user/project/.env.local", ".env.*", true},
		{"/home/user/project/app.env", "*.env", true},
		{"/home/user/project/.env.production", "*.env", false}, // ends with .production, not .env
		{"/home/user/project/main.go", ".env", false},
	}

	for _, tc := range tests {
		result := isFileNamed(filepath.Clean(tc.path), tc.pattern)
		if result != tc.expected {
			t.Errorf("isFileNamed(%s, %s) = %v, expected %v",
				tc.path, tc.pattern, result, tc.expected)
		}
	}
}
