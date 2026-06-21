// Package types defines the core protocol types shared across all carrel packages.
//
// Separating types avoids circular imports between the root carrel package
// and its sub-packages (policy, approval, audit, backend, etc.).
package types

import (
	"io"
	"time"
)

// ── Profile ────────────────────────────────────────────────────

// Profile represents a predefined security profile.
type Profile string

const (
	ProfileReadOnly       Profile = "read-only"
	ProfileWorkspaceWrite Profile = "workspace-write"
	ProfileBreakGlass     Profile = "break-glass"
)

// ── Action ─────────────────────────────────────────────────────

// ActionKind classifies the type of action an Agent wants to perform.
type ActionKind string

const (
	ActionExec    ActionKind = "exec"
	ActionFile    ActionKind = "file"
	ActionNetwork ActionKind = "network"
	ActionTool    ActionKind = "tool"
)

// Action represents a unified Agent tool call.
type Action struct {
	Kind    ActionKind     `json:"kind"`
	Exec    *ExecAction    `json:"exec,omitempty"`
	File    *FileAction    `json:"file,omitempty"`
	Network *NetworkAction `json:"network,omitempty"`
	Tool    *ToolAction    `json:"tool,omitempty"`
}

// ExecAction describes a command execution request.
type ExecAction struct {
	Args       []string          `json:"args"`
	Shell      string            `json:"shell,omitempty"`
	CWD        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	EnvPolicy  EnvPolicy         `json:"env_policy,omitempty"`
	StdinMode  string            `json:"stdin_mode,omitempty"`
	StdinBytes []byte            `json:"stdin_bytes,omitempty"`
	TTY        bool              `json:"tty,omitempty"`
	Intent     string            `json:"intent,omitempty"`
}

// EnvPolicy controls environment variable inheritance.
type EnvPolicy struct {
	InheritHost bool     `json:"inherit_host,omitempty"`
	Allow       []string `json:"allow,omitempty"`
	Deny        []string `json:"deny,omitempty"`
	Redact      []string `json:"redact,omitempty"`
}

// FileOp describes a file operation type.
type FileOp string

const (
	FileRead   FileOp = "read"
	FileWrite  FileOp = "write"
	FileCreate FileOp = "create"
	FileDelete FileOp = "delete"
	FileRename FileOp = "rename"
	FileList   FileOp = "list"
	FileStat   FileOp = "stat"
)

// FileAction describes a file access request.
type FileAction struct {
	Op          FileOp `json:"op"`
	Path        string `json:"path"`
	TargetPath  string `json:"target_path,omitempty"`
	ContentHash string `json:"content_hash,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	Intent      string `json:"intent,omitempty"`
}

// NetworkAction describes a network access request.
type NetworkAction struct {
	Op         string `json:"op"`
	URL        string `json:"url,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Method     string `json:"method,omitempty"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	Intent     string `json:"intent,omitempty"`
}

// ToolAction describes a generic tool invocation.
type ToolAction struct {
	Name     string            `json:"name"`
	Params   map[string]any    `json:"params,omitempty"`
	Intent   string            `json:"intent,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ── Decision ────────────────────────────────────────────────────

// Outcome is a policy decision outcome.
type Outcome string

const (
	Allow Outcome = "allow"
	Ask   Outcome = "ask"
	Deny  Outcome = "deny"
)

// Decision is the result of a policy evaluation.
type Decision struct {
	Outcome  Outcome       `json:"outcome"`
	Reason   string        `json:"reason"`
	RuleID   string        `json:"rule_id,omitempty"`
	Source   string        `json:"source"`
	Severity string        `json:"severity"`
	Steps    []ExplainStep `json:"steps,omitempty"`
}

// ExplainStep records one step in the decision chain.
type ExplainStep struct {
	Stage   string `json:"stage"`
	RuleID  string `json:"rule_id,omitempty"`
	Input   string `json:"input,omitempty"`
	Effect  string `json:"effect,omitempty"`
	Message string `json:"message"`
}

// ── Command & Result ───────────────────────────────────────────

// Command describes a command to execute.
type Command struct {
	Args  []string
	CWD   string
	Env   []string
	Stdin io.Reader
}

// Result holds command execution output.
type Result struct {
	ExitCode  int
	Stdout    string
	Stderr    string
	Duration  time.Duration
	TimedOut  bool
	Truncated bool
	AuditID   string
}

// ── Resource ────────────────────────────────────────────────────

// ResourceLimit defines resource constraints for execution.
type ResourceLimit struct {
	Timeout       time.Duration
	CPUQuota      int64
	MemoryBytes   int64
	PidsMax       int64
	FileSizeBytes int64
	OpenFiles     int64
	OutputBytes   int64
}

// ── Network ─────────────────────────────────────────────────────

// NetworkPolicy defines network access rules.
type NetworkPolicy struct {
	Default       Outcome
	AllowDomains  []string
	DenyDomains   []string
	DenyPrivateIP bool
}

// ── Approval ────────────────────────────────────────────────────

// ApprovalRequest is sent to the host when a policy returns "ask".
type ApprovalRequest struct {
	Envelope Envelope        `json:"envelope"`
	Subject  Subject         `json:"subject"`
	Session  SessionSpec     `json:"session"`
	Action   Action          `json:"action"`
	Decision Decision        `json:"decision"`
	Prompt   string          `json:"prompt"`
	Options  []ApprovalOption `json:"options"`
}

// ApprovalOption represents a choice the user can make.
type ApprovalOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Risk  string `json:"risk,omitempty"`
}

// ApprovalResponse is returned by the host after user decision.
type ApprovalResponse struct {
	RequestID string     `json:"request_id"`
	Decision  string     `json:"decision"`
	Scope     string     `json:"scope"`
	Reason    string     `json:"reason,omitempty"`
	ActorID   string     `json:"actor_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ── Audit ───────────────────────────────────────────────────────

// AuditEvent holds a structured audit record.
type AuditEvent struct {
	Time       time.Time `json:"time"`
	SessionID  string    `json:"session_id"`
	ActionID   string    `json:"action_id"`
	Kind       string    `json:"kind"`
	Tool       string    `json:"tool,omitempty"`
	Command    []string  `json:"command,omitempty"`
	Path       string    `json:"path,omitempty"`
	Domain     string    `json:"domain,omitempty"`
	Decision   string    `json:"decision"`
	RuleID     string    `json:"rule_id,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Backend    string    `json:"backend"`
	ExitCode   int       `json:"exit_code,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Truncated  bool      `json:"truncated,omitempty"`
}

// ── Protocol Envelope Types ─────────────────────────────────────

// ProtocolVersion identifies the I/O protocol version.
type ProtocolVersion string

const ProtocolV1 ProtocolVersion = "carrel.v1"

// Envelope wraps every request and response.
type Envelope struct {
	Version   ProtocolVersion   `json:"version"`
	RequestID string            `json:"request_id"`
	TraceID   string            `json:"trace_id,omitempty"`
	ParentID  string            `json:"parent_id,omitempty"`
	Time      time.Time         `json:"time"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Subject describes who is making the request.
type Subject struct {
	UserID   string `json:"user_id,omitempty"`
	AgentID  string `json:"agent_id,omitempty"`
	TenantID string `json:"tenant_id,omitempty"`
	TaskID   string `json:"task_id,omitempty"`
	ToolName string `json:"tool_name,omitempty"`
	Source   string `json:"source,omitempty"`
}

// SessionSpec describes the execution context.
type SessionSpec struct {
	SessionID string      `json:"session_id"`
	Workspace string      `json:"workspace"`
	CWD       string      `json:"cwd,omitempty"`
	TempDir   string      `json:"temp_dir,omitempty"`
	Readonly  bool        `json:"readonly,omitempty"`
	ExtraRoots []PathGrant `json:"extra_roots,omitempty"`
}

// PathGrant represents an explicit path grant.
type PathGrant struct {
	Path   string   `json:"path"`
	Access []string `json:"access"`
	Reason string   `json:"reason,omitempty"`
}

// ── Sandbox Spec Types ──────────────────────────────────────────

// SandboxSpec defines isolation and resource requirements.
type SandboxSpec struct {
	Profile    string         `json:"profile"`
	Backend    string         `json:"backend"`
	Filesystem FilesystemSpec `json:"filesystem"`
	Network    NetworkSpec    `json:"network"`
	Resources  ResourceSpec   `json:"resources"`
}

// FilesystemSpec defines filesystem isolation parameters.
type FilesystemSpec struct {
	WorkspaceMode string      `json:"workspace_mode"`
	Mounts        []MountSpec `json:"mounts,omitempty"`
	DenyPaths     []string    `json:"deny_paths,omitempty"`
}

// MountSpec describes a bind mount.
type MountSpec struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Mode   string `json:"mode"`
}

// NetworkSpec defines network isolation parameters.
type NetworkSpec struct {
	Mode          string   `json:"mode"`
	AllowDomains  []string `json:"allow_domains,omitempty"`
	DenyDomains   []string `json:"deny_domains,omitempty"`
	DenyPrivateIP bool     `json:"deny_private_ip"`
}

// ResourceSpec defines resource limits.
type ResourceSpec struct {
	TimeoutMillis int64 `json:"timeout_millis,omitempty"`
	MemoryBytes   int64 `json:"memory_bytes,omitempty"`
	CPUQuota      int64 `json:"cpu_quota,omitempty"`
	PidsMax       int64 `json:"pids_max,omitempty"`
	OutputBytes   int64 `json:"output_bytes,omitempty"`
	OpenFiles     int64 `json:"open_files,omitempty"`
}

// ── Request/Response ────────────────────────────────────────────

// RunRequest is the complete input to a carrel sandbox execution.
type RunRequest struct {
	Envelope    Envelope    `json:"envelope"`
	Subject     Subject     `json:"subject"`
	Session     SessionSpec `json:"session"`
	Action      Action      `json:"action"`
	Sandbox     SandboxSpec `json:"sandbox"`
	PolicyHints PolicyHints `json:"policy_hints,omitempty"`
	Stream      StreamSpec  `json:"stream,omitempty"`
}

// RunResponse is the complete output from a carrel sandbox execution.
type RunResponse struct {
	Envelope Envelope          `json:"envelope"`
	Decision Decision          `json:"decision"`
	Approval *ApprovalResponse `json:"approval,omitempty"`
	Result   *ExecutionResult  `json:"result,omitempty"`
	Changes  *FileChangeSet    `json:"changes,omitempty"`
	Usage    ResourceUsage     `json:"usage,omitempty"`
	Events   []RuntimeEvent    `json:"events,omitempty"`
	Error    *CarrelError      `json:"error,omitempty"`
}

// ExecutionResult holds command execution output.
type ExecutionResult struct {
	ExitCode       int       `json:"exit_code"`
	Stdout         string    `json:"stdout,omitempty"`
	Stderr         string    `json:"stderr,omitempty"`
	StartedAt      time.Time `json:"started_at"`
	EndedAt        time.Time `json:"ended_at"`
	DurationMillis int64     `json:"duration_millis"`
	TimedOut       bool      `json:"timed_out,omitempty"`
	Truncated      bool      `json:"truncated,omitempty"`
}

// ── Events & Changes ────────────────────────────────────────────

// RuntimeEvent represents a streaming event during execution.
type RuntimeEvent struct {
	Envelope Envelope `json:"envelope"`
	Type     string   `json:"type"`
	Sequence int64    `json:"sequence"`
	Payload  any      `json:"payload,omitempty"`
}

// FileChangeSet records file modifications.
type FileChangeSet struct {
	BaseSnapshot string       `json:"base_snapshot,omitempty"`
	Changes      []FileChange `json:"changes,omitempty"`
}

// FileChange records a single file modification.
type FileChange struct {
	Op        string `json:"op"`
	Path      string `json:"path"`
	OldPath   string `json:"old_path,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Hash      string `json:"hash,omitempty"`
}

// ResourceUsage records resource consumption.
type ResourceUsage struct {
	CPUTimeMillis int64 `json:"cpu_time_millis,omitempty"`
	MaxRSSBytes   int64 `json:"max_rss_bytes,omitempty"`
	PidsPeak      int64 `json:"pids_peak,omitempty"`
	OutputBytes   int64 `json:"output_bytes,omitempty"`
	NetworkBytes  int64 `json:"network_bytes,omitempty"`
}

// ── Misc ────────────────────────────────────────────────────────

// StreamSpec controls streaming output behavior.
type StreamSpec struct {
	Stdout bool `json:"stdout,omitempty"`
	Stderr bool `json:"stderr,omitempty"`
	Events bool `json:"events,omitempty"`
}

// PolicyHints carries per-request policy overrides.
type PolicyHints struct {
	DefaultOutcome string       `json:"default_outcome,omitempty"`
	Rules          []PolicyRule `json:"rules,omitempty"`
}

// PolicyRule defines a single policy rule.
type PolicyRule struct {
	ID       string   `json:"id"`
	Effect   string   `json:"effect"`
	Kind     string   `json:"kind"`
	Pattern  string   `json:"pattern"`
	Ops      []string `json:"ops,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Priority int      `json:"priority,omitempty"`
}

// CarrelError represents a structured execution error.
type CarrelError struct {
	Code      ErrorCode         `json:"code"`
	Message   string            `json:"message"`
	Retryable bool              `json:"retryable"`
	Details   map[string]string `json:"details,omitempty"`
}

// ErrorCode categorizes errors.
type ErrorCode string

const (
	ErrPolicyDeny     ErrorCode = "policy_deny"
	ErrApprovalDeny   ErrorCode = "approval_deny"
	ErrInvalidRequest ErrorCode = "invalid_request"
	ErrSandboxPrepare ErrorCode = "sandbox_prepare_failed"
	ErrExecution      ErrorCode = "execution_failed"
	ErrTimeout        ErrorCode = "timeout"
	ErrResourceLimit  ErrorCode = "resource_limit"
	ErrInternal       ErrorCode = "internal"
)

func (e *CarrelError) Error() string {
	return e.Message
}
