// Package carrel provides a lightweight, embeddable security sandbox runtime for Go AI Agents.
//
// Carrel offers atomic, low-coupling Agent infra capabilities: controlled code execution,
// file isolation, network governance, audit logging, and resource limiting — all accessible
// via `go mod` integration.
//
// # Quick Start
//
//	sb, err := carrel.New(carrel.Config{
//	    Profile:   carrel.ProfileWorkspaceWrite,
//	    Workspace: "/path/to/repo",
//	    Network: carrel.NetworkPolicy{
//	        Default:      carrel.Deny,
//	        AllowDomains: []string{"proxy.golang.org"},
//	    },
//	})
//	if err != nil { panic(err) }
//	defer sb.Close(context.Background())
//
//	result, err := sb.Run(ctx, carrel.Command{
//	    Args: []string{"go", "test", "./..."},
//	})
package carrel

import (
	"context"
	"io"
	"time"

	"github.com/wzhongyou/carrel/types"
)

// ── Re-export key types for convenience ─────────────────────────

// Profile
type (
	Profile = types.Profile
)

const (
	ProfileReadOnly       = types.ProfileReadOnly
	ProfileWorkspaceWrite = types.ProfileWorkspaceWrite
	ProfileBreakGlass     = types.ProfileBreakGlass
)

// Action
type (
	ActionKind    = types.ActionKind
	Action        = types.Action
	ExecAction    = types.ExecAction
	FileAction    = types.FileAction
	NetworkAction = types.NetworkAction
	ToolAction    = types.ToolAction
	FileOp        = types.FileOp
	EnvPolicy     = types.EnvPolicy
)

const (
	ActionExec    = types.ActionExec
	ActionFile    = types.ActionFile
	ActionNetwork = types.ActionNetwork
	ActionTool    = types.ActionTool
)

const (
	FileRead   = types.FileRead
	FileWrite  = types.FileWrite
	FileCreate = types.FileCreate
	FileDelete = types.FileDelete
	FileRename = types.FileRename
	FileList   = types.FileList
	FileStat   = types.FileStat
)

// Decision
type (
	Outcome     = types.Outcome
	Decision    = types.Decision
	ExplainStep = types.ExplainStep
)

const (
	Allow = types.Allow
	Ask   = types.Ask
	Deny  = types.Deny
)

// Command & Result
type (
	Command = types.Command
	Result  = types.Result
)

// Other types
type (
	ResourceLimit    = types.ResourceLimit
	NetworkPolicy    = types.NetworkPolicy
	AuditEvent       = types.AuditEvent
	ApprovalRequest  = types.ApprovalRequest
	ApprovalResponse = types.ApprovalResponse
	ApprovalOption   = types.ApprovalOption
	SessionSpec      = types.SessionSpec
)

// ── Config ──────────────────────────────────────────────────────

// Config holds all configuration for creating a Sandbox.
type Config struct {
	Profile   Profile
	Workspace string
	Backend   Backend
	Policy    PolicyEngine
	Approver  ApproverService
	Auditor   AuditorService
	Resources ResourceLimit
	Network   NetworkPolicy
}

// Backend interface for execution backends.
type Backend interface {
	Prepare(ctx context.Context, workspace, tempDir string) (interface{}, error)
	Run(ctx context.Context, handle interface{}, cmd Command) (Result, error)
	Destroy(ctx context.Context, handle interface{}) error
}

// PolicyEngine evaluates actions against policies.
type PolicyEngine interface {
	Decide(ctx context.Context, action Action) (Decision, error)
}

// ApproverService handles approval requests.
type ApproverService interface {
	Approve(ctx context.Context, req ApprovalRequest) (ApprovalResponse, error)
}

// AuditorService records audit events.
type AuditorService interface {
	Log(ctx context.Context, event AuditEvent) error
	Close() error
}

// ── Sandbox ─────────────────────────────────────────────────────

// Sandbox is the main carrel sandbox instance.
type Sandbox struct {
	config   Config
	session  *Session
	backend  Backend
	policy   PolicyEngine
	approver ApproverService
	auditor  AuditorService
}

// ── Session ─────────────────────────────────────────────────────

// Session holds per-sandbox-session state.
type Session struct {
	ID        string
	Workspace string
	CWD       string
	TempDir   string
	createdAt time.Time
}

// Ensure compatibility
var _ io.Reader = nil
