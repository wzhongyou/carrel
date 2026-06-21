package carrel

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/wzhongyou/carrel/types"
)

// NewSession creates a new session with a unique ID and temporary directory.
func NewSession(workspace string, readonly bool) (*Session, error) {
	if workspace == "" {
		return nil, fmt.Errorf("carrel: workspace is required")
	}

	absWorkspace, err := filepath.Abs(workspace)
	if err != nil {
		return nil, fmt.Errorf("carrel: failed to resolve workspace path: %w", err)
	}

	realWorkspace, err := filepath.EvalSymlinks(absWorkspace)
	if err != nil {
		realWorkspace = filepath.Clean(absWorkspace)
	}

	id := "sess_" + randomHex(8)

	tempDir, err := os.MkdirTemp("", "carrel-"+id+"-*")
	if err != nil {
		return nil, fmt.Errorf("carrel: failed to create temp directory: %w", err)
	}

	return &Session{
		ID:        id,
		Workspace: realWorkspace,
		CWD:       realWorkspace,
		TempDir:   tempDir,
		createdAt: time.Now(),
	}, nil
}

// Close cleans up session resources.
func (s *Session) Close() error {
	if s.TempDir != "" {
		if err := os.RemoveAll(s.TempDir); err != nil {
			return fmt.Errorf("carrel: failed to remove temp dir: %w", err)
		}
	}
	return nil
}

// NewUUID generates a unique identifier using crypto/rand.
func NewUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("id_%d_%s", time.Now().UnixNano(), randomHex(4))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("carrel: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

// Ensure types import is used
var _ = types.ProtocolV1
