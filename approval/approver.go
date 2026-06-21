package approval

import (
	"context"
	"sync"
	"time"

	"github.com/wzhongyou/carrel/types"
)

// Approver handles policy decisions that require host/user input.
type Approver interface {
	Approve(ctx context.Context, req types.ApprovalRequest) (types.ApprovalResponse, error)
}

// MemoryApprover stores session-scoped approval decisions in memory.
type MemoryApprover struct {
	mu            sync.RWMutex
	sessionAllows map[string]bool
	sessionDenies map[string]bool
	fallback      Approver
}

// NewMemoryApprover creates a new in-memory approval cache.
func NewMemoryApprover(fallback Approver) *MemoryApprover {
	return &MemoryApprover{
		sessionAllows: make(map[string]bool),
		sessionDenies: make(map[string]bool),
		fallback:      fallback,
	}
}

// Approve checks the session cache first, then delegates to the fallback.
func (ma *MemoryApprover) Approve(ctx context.Context, req types.ApprovalRequest) (types.ApprovalResponse, error) {
	key := approvalKey(req.Action)

	ma.mu.RLock()
	if ma.sessionDenies[key] {
		ma.mu.RUnlock()
		return types.ApprovalResponse{
			RequestID: req.Envelope.RequestID,
			Decision:  "deny",
			Scope:     "session",
			Reason:    "previously denied for this session",
			ActorID:   "memory-approver",
		}, nil
	}
	if ma.sessionAllows[key] {
		ma.mu.RUnlock()
		return types.ApprovalResponse{
			RequestID: req.Envelope.RequestID,
			Decision:  "allow",
			Scope:     "session",
			Reason:    "previously allowed for this session",
			ActorID:   "memory-approver",
		}, nil
	}
	ma.mu.RUnlock()

	if ma.fallback == nil {
		return types.ApprovalResponse{
			RequestID: req.Envelope.RequestID,
			Decision:  "deny",
			Scope:     "once",
			Reason:    "no approval handler configured; denying by default",
		}, nil
	}

	resp, err := ma.fallback.Approve(ctx, req)
	if err != nil {
		return resp, err
	}

	if resp.Scope == "session" {
		ma.mu.Lock()
		if resp.Decision == "allow" {
			ma.sessionAllows[key] = true
		} else {
			ma.sessionDenies[key] = true
		}
		ma.mu.Unlock()
	}

	return resp, nil
}

func (ma *MemoryApprover) AllowSession(key string) {
	ma.mu.Lock()
	ma.sessionAllows[key] = true
	ma.mu.Unlock()
}

func (ma *MemoryApprover) DenySession(key string) {
	ma.mu.Lock()
	ma.sessionDenies[key] = true
	ma.mu.Unlock()
}

func (ma *MemoryApprover) Reset() {
	ma.mu.Lock()
	ma.sessionAllows = make(map[string]bool)
	ma.sessionDenies = make(map[string]bool)
	ma.mu.Unlock()
}

// InteractiveApprover delegates to a callback.
type InteractiveApprover struct {
	AllowFn func(ctx context.Context, req types.ApprovalRequest) (types.ApprovalResponse, error)
}

func (ia *InteractiveApprover) Approve(ctx context.Context, req types.ApprovalRequest) (types.ApprovalResponse, error) {
	if ia.AllowFn == nil {
		return types.ApprovalResponse{
			RequestID: req.Envelope.RequestID,
			Decision:  "deny",
			Scope:     "once",
			Reason:    "no interactive handler configured",
		}, nil
	}
	return ia.AllowFn(ctx, req)
}

// AlwaysAllowApprover is a simple approver that always allows.
type AlwaysAllowApprover struct{}

func (AlwaysAllowApprover) Approve(ctx context.Context, req types.ApprovalRequest) (types.ApprovalResponse, error) {
	return types.ApprovalResponse{
		RequestID: req.Envelope.RequestID,
		Decision:  "allow",
		Scope:     "session",
		Reason:    "always-allow approver configured",
		ActorID:   "always-allow",
	}, nil
}

// AlwaysDenyApprover always denies.
type AlwaysDenyApprover struct{}

func (AlwaysDenyApprover) Approve(ctx context.Context, req types.ApprovalRequest) (types.ApprovalResponse, error) {
	return types.ApprovalResponse{
		RequestID: req.Envelope.RequestID,
		Decision:  "deny",
		Scope:     "once",
		Reason:    "always-deny approver configured",
		ActorID:   "always-deny",
	}, nil
}

func approvalKey(action types.Action) string {
	switch action.Kind {
	case types.ActionExec:
		if action.Exec != nil {
			return "exec:" + joinArgs(action.Exec.Args)
		}
	case types.ActionFile:
		if action.File != nil {
			return "file:" + string(action.File.Op) + ":" + action.File.Path
		}
	case types.ActionNetwork:
		if action.Network != nil {
			return "net:" + action.Network.Host
		}
	case types.ActionTool:
		if action.Tool != nil {
			return "tool:" + action.Tool.Name
		}
	}
	return "unknown:" + time.Now().Format(time.RFC3339Nano)
}

func joinArgs(args []string) string {
	result := ""
	for i, a := range args {
		if i > 0 {
			result += " "
		}
		result += a
	}
	return result
}
