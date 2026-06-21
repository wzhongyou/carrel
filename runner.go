package carrel

import (
	"context"
	"fmt"
	"time"
)

// runner implements the core execution pipeline: Policy → Approval → Backend → Audit.
type runner struct {
	policy   PolicyEngine
	approver ApproverService
	backend  Backend
	auditor  AuditorService
	session  *Session
}

// run executes an action through the full pipeline.
func (r *runner) run(ctx context.Context, action Action) (Result, error) {
	actionID := NewUUID()
	startTime := time.Now()

	// Step 1: Policy decision
	decision, err := r.policy.Decide(ctx, action)
	if err != nil {
		r.auditDeny(ctx, action, actionID, "policy_error", err.Error())
		return Result{}, fmt.Errorf("carrel: policy evaluation failed: %w", err)
	}

	// Step 2: Handle deny
	if decision.Outcome == Deny {
		r.auditDeny(ctx, action, actionID, decision.RuleID, decision.Reason)
		return Result{}, fmt.Errorf("carrel: action denied by policy: %s", decision.Reason)
	}

	// Step 3: Handle ask
	if decision.Outcome == Ask {
		approvalResp, err := r.approver.Approve(ctx, ApprovalRequest{
			Session: SessionSpec{
				SessionID: r.session.ID,
				Workspace: r.session.Workspace,
				CWD:       r.session.CWD,
				TempDir:   r.session.TempDir,
			},
			Action:   action,
			Decision: decision,
			Prompt:   fmt.Sprintf("Approve: %s", decision.Reason),
			Options: []ApprovalOption{
				{Value: "allow_once", Label: "Allow once", Risk: "low"},
				{Value: "allow_session", Label: "Allow for session", Risk: "medium"},
				{Value: "deny_once", Label: "Deny once", Risk: "low"},
				{Value: "deny_session", Label: "Deny for session", Risk: "medium"},
			},
		})
		if err != nil {
			r.auditDeny(ctx, action, actionID, "approval_error", err.Error())
			return Result{}, fmt.Errorf("carrel: approval failed: %w", err)
		}

		if approvalResp.Decision == "deny" {
			r.auditDeny(ctx, action, actionID, "approval_denied", approvalResp.Reason)
			return Result{}, fmt.Errorf("carrel: action denied by user: %s", approvalResp.Reason)
		}
	}

	// Step 4: Prepare backend
	handle, err := r.backend.Prepare(ctx, r.session.Workspace, r.session.TempDir)
	if err != nil {
		r.auditError(ctx, action, actionID, err.Error())
		return Result{}, fmt.Errorf("carrel: sandbox preparation failed: %w", err)
	}
	defer r.backend.Destroy(ctx, handle)

	// Step 5: Execute
	var cmd Command
	switch action.Kind {
	case ActionExec:
		if action.Exec == nil {
			return Result{}, fmt.Errorf("carrel: exec action with nil Exec")
		}
		cmd = Command{
			Args:  action.Exec.Args,
			CWD:   action.Exec.CWD,
			Env:   mapToEnvList(action.Exec.Env),
		}
	default:
		return Result{}, fmt.Errorf("carrel: unsupported action kind for execution: %s", action.Kind)
	}

	result, err := r.backend.Run(ctx, handle, cmd)

	// Step 6: Audit
	auditEvent := AuditEvent{
		Time:       startTime,
		SessionID:  r.session.ID,
		ActionID:   actionID,
		Kind:       string(action.Kind),
		Decision:   string(decision.Outcome),
		RuleID:     decision.RuleID,
		Reason:     decision.Reason,
		Backend:    "process",
		ExitCode:   result.ExitCode,
		DurationMS: result.Duration.Milliseconds(),
		Truncated:  result.Truncated,
	}

	if action.Exec != nil {
		auditEvent.Command = action.Exec.Args
	}
	if action.File != nil {
		auditEvent.Path = action.File.Path
	}
	if action.Network != nil {
		auditEvent.Domain = action.Network.Host
	}

	if err != nil && !result.TimedOut {
		auditEvent.Decision = "error"
	}
	if result.TimedOut {
		auditEvent.Decision = "timeout"
	}

	if r.auditor != nil {
		r.auditor.Log(ctx, auditEvent)
	}

	result.AuditID = actionID

	if err != nil {
		if result.TimedOut {
			return result, fmt.Errorf("carrel: command timed out after %v", result.Duration)
		}
		return result, fmt.Errorf("carrel: execution failed: %w", err)
	}

	return result, nil
}

func (r *runner) auditDeny(ctx context.Context, action Action, actionID, ruleID, reason string) {
	if r.auditor == nil {
		return
	}

	event := AuditEvent{
		Time:      time.Now(),
		SessionID: r.session.ID,
		ActionID:  actionID,
		Kind:      string(action.Kind),
		Decision:  string(Deny),
		RuleID:    ruleID,
		Reason:    reason,
		Backend:   "policy",
	}

	if action.Exec != nil {
		event.Command = action.Exec.Args
	}
	if action.File != nil {
		event.Path = action.File.Path
	}
	if action.Network != nil {
		event.Domain = action.Network.Host
	}

	r.auditor.Log(ctx, event)
}

func (r *runner) auditError(ctx context.Context, action Action, actionID, errMsg string) {
	if r.auditor == nil {
		return
	}

	r.auditor.Log(ctx, AuditEvent{
		Time:      time.Now(),
		SessionID: r.session.ID,
		ActionID:  actionID,
		Kind:      string(action.Kind),
		Decision:  "error",
		Reason:    errMsg,
		Backend:   "internal",
	})
}

func mapToEnvList(envMap map[string]string) []string {
	if envMap == nil {
		return nil
	}
	var env []string
	for k, v := range envMap {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	return env
}
