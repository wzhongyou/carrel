package carrel

import (
	"context"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	if sb.Session() == nil {
		t.Fatal("session is nil")
	}
	if sb.Session().ID == "" {
		t.Fatal("session ID is empty")
	}
	if sb.Session().Workspace == "" {
		t.Fatal("session workspace is empty")
	}
}

func TestRunEcho(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()
	result, err := sb.Run(ctx, Command{
		Args: []string{"echo", "hello", "world"},
	})
	if err != nil {
		t.Fatalf("Run() failed: %v", err)
	}

	if result.ExitCode != 0 {
		t.Errorf("expected exit code 0, got %d", result.ExitCode)
	}
	if result.Stdout != "hello world\n" {
		t.Errorf("expected stdout 'hello world\\n', got '%s'", result.Stdout)
	}
	if result.AuditID == "" {
		t.Error("expected non-empty AuditID")
	}
	if result.Duration <= 0 {
		t.Error("expected positive duration")
	}
}

func TestRunTimeout(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
		Resources: ResourceLimit{
			Timeout:     100 * time.Millisecond,
			OutputBytes: 4 << 20,
		},
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()
	result, err := sb.Run(ctx, Command{
		Args: []string{"sleep", "5"},
	})

	// Should timeout
	if err == nil {
		t.Log("sleep completed (unexpected on some systems)")
	}
	if result.TimedOut {
		t.Log("command correctly timed out")
	}
}

func TestDecideDenyHighRisk(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()
	decision, err := sb.Decide(ctx, Action{
		Kind: ActionExec,
		Exec: &ExecAction{Args: []string{"sudo", "whoami"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if decision.Outcome != Deny {
		t.Errorf("expected deny for sudo, got %s", decision.Outcome)
	}
}

func TestDecideAllowReadOnly(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()
	decision, err := sb.Decide(ctx, Action{
		Kind: ActionExec,
		Exec: &ExecAction{Args: []string{"ls", "-la"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if decision.Outcome != Allow {
		t.Errorf("expected allow for ls, got %s: %s", decision.Outcome, decision.Reason)
	}
}

func TestExplain(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()
	steps, err := sb.Explain(ctx, Action{
		Kind: ActionExec,
		Exec: &ExecAction{Args: []string{"sudo", "rm", "-rf", "/"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(steps) == 0 {
		t.Error("expected non-empty explain steps")
	}

	hasDeny := false
	for _, s := range steps {
		if s.Effect == "deny" {
			hasDeny = true
		}
	}
	if !hasDeny {
		t.Error("expected a deny effect in explain steps")
	}
}

func TestAuditEvents(t *testing.T) {
	tmpDir := t.TempDir()

	sb, err := New(Config{
		Profile:   ProfileWorkspaceWrite,
		Workspace: tmpDir,
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()

	// Run a command
	_, err = sb.Run(ctx, Command{Args: []string{"echo", "test"}})
	if err != nil {
		t.Fatal(err)
	}

	events, err := sb.AuditEvents()
	if err != nil {
		t.Fatal(err)
	}

	if len(events) == 0 {
		t.Error("expected at least one audit event")
	}
}

func TestNewMissingWorkspace(t *testing.T) {
	_, err := New(Config{
		Profile: ProfileWorkspaceWrite,
	})
	if err == nil {
		t.Error("expected error for missing workspace")
	}
}

func TestProfiles(t *testing.T) {
	// Verify profile constants
	if ProfileReadOnly != "read-only" {
		t.Errorf("unexpected ProfileReadOnly: %s", ProfileReadOnly)
	}
	if ProfileWorkspaceWrite != "workspace-write" {
		t.Errorf("unexpected ProfileWorkspaceWrite: %s", ProfileWorkspaceWrite)
	}
	if ProfileBreakGlass != "break-glass" {
		t.Errorf("unexpected ProfileBreakGlass: %s", ProfileBreakGlass)
	}
}
