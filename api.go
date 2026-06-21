package carrel

import (
	"context"
	"fmt"
	"time"

	"github.com/wzhongyou/carrel/approval"
	"github.com/wzhongyou/carrel/audit"
	"github.com/wzhongyou/carrel/backend/process"
	"github.com/wzhongyou/carrel/policy"
	"github.com/wzhongyou/carrel/resource"
	"github.com/wzhongyou/carrel/types"
)

// New creates a new Sandbox from the given configuration.
func New(cfg Config) (*Sandbox, error) {
	if cfg.Workspace == "" {
		return nil, fmt.Errorf("carrel: workspace is required")
	}

	// Create session
	sess, err := NewSession(cfg.Workspace, cfg.Profile == ProfileReadOnly)
	if err != nil {
		return nil, fmt.Errorf("carrel: failed to create session: %w", err)
	}

	// Set up resource defaults
	if cfg.Resources.Timeout <= 0 {
		cfg.Resources.Timeout = 2 * time.Minute
	}
	if cfg.Resources.MemoryBytes <= 0 {
		cfg.Resources.MemoryBytes = 1 << 30
	}
	if cfg.Resources.PidsMax <= 0 {
		cfg.Resources.PidsMax = 128
	}
	if cfg.Resources.OutputBytes <= 0 {
		cfg.Resources.OutputBytes = 4 << 20
	}

	// Backend
	var be Backend
	if cfg.Backend != nil {
		be = cfg.Backend
	} else {
		be = process.New(resource.Limit{
			Timeout:     cfg.Resources.Timeout,
			MemoryBytes: cfg.Resources.MemoryBytes,
			PidsMax:     cfg.Resources.PidsMax,
			OutputBytes: cfg.Resources.OutputBytes,
			OpenFiles:   cfg.Resources.OpenFiles,
		})
	}

	// Policy
	var pol PolicyEngine
	if cfg.Policy != nil {
		pol = cfg.Policy
	} else {
		pol = buildDefaultPolicy(cfg)
	}

	// Approver
	var appr ApproverService
	if cfg.Approver != nil {
		appr = cfg.Approver
	} else {
		appr = approval.NewMemoryApprover(nil)
	}

	// Auditor
	var aud AuditorService
	if cfg.Auditor != nil {
		aud = cfg.Auditor
	} else {
		aud = audit.NewMemoryAuditor()
	}

	return &Sandbox{
		config:   cfg,
		session:  sess,
		backend:  be,
		policy:   pol,
		approver: appr,
		auditor:  aud,
	}, nil
}

// Run executes a command through the full pipeline.
func (s *Sandbox) Run(ctx context.Context, cmd Command) (Result, error) {
	action := Action{
		Kind: ActionExec,
		Exec: &ExecAction{
			Args: cmd.Args,
			CWD:  cmd.CWD,
			Env:  envListToMap(cmd.Env),
		},
	}

	if cmd.CWD == "" {
		action.Exec.CWD = s.session.CWD
	}

	r := &runner{
		policy:   s.policy,
		approver: s.approver,
		backend:  s.backend,
		auditor:  s.auditor,
		session:  s.session,
	}

	return r.run(ctx, action)
}

// Decide evaluates an action against the configured policy without executing it.
func (s *Sandbox) Decide(ctx context.Context, action Action) (Decision, error) {
	return s.policy.Decide(ctx, action)
}

// Explain returns a detailed explanation of how the policy would handle an action.
func (s *Sandbox) Explain(ctx context.Context, action Action) ([]ExplainStep, error) {
	decision, err := s.policy.Decide(ctx, action)
	if err != nil {
		return nil, err
	}

	steps := []ExplainStep{
		{
			Stage:   "policy",
			Effect:  string(decision.Outcome),
			RuleID:  decision.RuleID,
			Message: decision.Reason,
		},
	}

	steps = append(steps, decision.Steps...)
	return steps, nil
}

// Close cleans up sandbox resources.
func (s *Sandbox) Close(ctx context.Context) error {
	if s.auditor != nil {
		s.auditor.Close()
	}
	return s.session.Close()
}

// Session returns the current session information.
func (s *Sandbox) Session() *Session {
	return s.session
}

// Config returns the sandbox configuration.
func (s *Sandbox) Config() Config {
	return s.config
}

// AuditEvents returns recorded audit events if using MemoryAuditor.
func (s *Sandbox) AuditEvents() ([]AuditEvent, error) {
	ma, ok := s.auditor.(*audit.MemoryAuditor)
	if !ok {
		return nil, fmt.Errorf("carrel: auditor is not a MemoryAuditor")
	}
	return ma.Events(), nil
}

// buildDefaultPolicy creates the default composite policy based on the profile.
func buildDefaultPolicy(cfg Config) PolicyEngine {
	policies := []policy.Policy{
		policy.BuiltinCommandPolicy(),
		policy.BuiltinFilePolicy(cfg.Workspace),
		policy.BuiltinNetworkPolicy(cfg.Network.AllowDomains),
	}

	result := policy.ComposePolicies(policies...)

	switch cfg.Profile {
	case ProfileReadOnly:
		result.WithDefaultOutcome(types.Deny)
	case ProfileWorkspaceWrite:
		result.WithDefaultOutcome(types.Ask)
	case ProfileBreakGlass:
		result.WithDefaultOutcome(types.Allow)
	default:
		result.WithDefaultOutcome(types.Ask)
	}

	return result
}

func envListToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, e := range env {
		for i := 0; i < len(e); i++ {
			if e[i] == '=' {
				m[e[:i]] = e[i+1:]
				break
			}
		}
	}
	return m
}
