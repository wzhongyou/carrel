package fs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizePath(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		name      string
		path      string
		cwd       string
		workspace string
		wantErr   bool
	}{
		{"absolute path", "/tmp/test.txt", "", "", false},
		{"relative with cwd", "test.txt", tmpDir, "", false},
		{"relative with workspace", "test.txt", "", tmpDir, false},
		{"no cwd or workspace", "test.txt", "", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizePath(tc.path, tc.cwd, tc.workspace)
			if tc.wantErr && err == nil {
				t.Errorf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestIsWithinRoot(t *testing.T) {
	root := "/home/user/project"

	tests := []struct {
		path     string
		expected bool
	}{
		{"/home/user/project/main.go", true},
		{"/home/user/project/sub/dir/file.txt", true},
		{"/home/user/project", true},
		{"/home/user/other", false},
		{"/etc/passwd", false},
	}

	for _, tc := range tests {
		result := IsWithinRoot(tc.path, root)
		if result != tc.expected {
			t.Errorf("IsWithinRoot(%s, %s) = %v, expected %v", tc.path, root, result, tc.expected)
		}
	}
}

func TestIsSensitivePath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("cannot get home directory")
	}

	sensitivePaths := []string{
		".env",
		".env.production",
		filepath.Join(home, ".ssh", "id_rsa"),
		filepath.Join(home, ".aws", "credentials"),
		"/var/run/docker.sock",
	}

	for _, p := range sensitivePaths {
		sensitive, reason := IsSensitivePath(p)
		if !sensitive {
			t.Errorf("expected %s to be sensitive", p)
		} else {
			t.Logf("OK: %s is sensitive: %s", p, reason)
		}
	}

	nonSensitivePaths := []string{
		"/home/user/project/main.go",
		"/tmp/test.txt",
		"/usr/local/bin/go",
	}

	for _, p := range nonSensitivePaths {
		sensitive, _ := IsSensitivePath(p)
		if sensitive {
			t.Errorf("expected %s to NOT be sensitive", p)
		}
	}
}

func TestFileJournal(t *testing.T) {
	journal := NewFileJournal()

	journal.RecordCreate("/tmp/test.txt")
	journal.RecordModify("/tmp/test.txt", []byte("original content"))
	journal.RecordDelete("/tmp/test2.txt", []byte("deleted content"))

	if journal.Count() != 3 {
		t.Errorf("expected 3 changes, got %d", journal.Count())
	}
}

func TestSnapshotFiles(t *testing.T) {
	tmpDir := t.TempDir()

	// Create test files
	os.WriteFile(filepath.Join(tmpDir, "a.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(tmpDir, "b.txt"), []byte("world"), 0o644)

	snap, err := SnapshotFiles(tmpDir)
	if err != nil {
		t.Fatal(err)
	}

	if len(snap) != 2 {
		t.Errorf("expected 2 files in snapshot, got %d", len(snap))
	}
}
