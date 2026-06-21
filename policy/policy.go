package policy

import (
	"context"
	"fmt"

	"github.com/wzhongyou/carrel/types"
)

// Policy evaluates an action and returns a decision.
type Policy interface {
	Decide(ctx context.Context, action types.Action) (types.Decision, error)
}

// CompositePolicy combines multiple policies with deny-first semantics.
type CompositePolicy struct {
	policies       []Policy
	defaultOutcome types.Outcome
}

// ComposePolicies creates a composite policy.
func ComposePolicies(policies ...Policy) *CompositePolicy {
	return &CompositePolicy{
		policies:       policies,
		defaultOutcome: types.Ask,
	}
}

// WithDefaultOutcome sets the default outcome when no policy matches.
func (cp *CompositePolicy) WithDefaultOutcome(outcome types.Outcome) *CompositePolicy {
	cp.defaultOutcome = outcome
	return cp
}

// Decide evaluates all policies and returns the combined decision.
func (cp *CompositePolicy) Decide(ctx context.Context, action types.Action) (types.Decision, error) {
	if len(cp.policies) == 0 {
		return types.Decision{
			Outcome:  cp.defaultOutcome,
			Reason:   "no policies configured",
			Source:   "carrel",
			Severity: "info",
		}, nil
	}

	var steps []types.ExplainStep
	foundAsk := false
	foundAllow := false

	for i, p := range cp.policies {
		dec, err := p.Decide(ctx, action)
		if err != nil {
			return types.Decision{}, fmt.Errorf("policy[%d]: %w", i, err)
		}

		steps = append(steps, dec.Steps...)

		switch dec.Outcome {
		case types.Deny:
			dec.Steps = steps
			return dec, nil
		case types.Ask:
			foundAsk = true
		case types.Allow:
			foundAllow = true
		}
	}

	if foundAsk {
		return types.Decision{
			Outcome:  types.Ask,
			Reason:   "at least one policy requires approval",
			Source:   "composite",
			Severity: "info",
			Steps:    steps,
		}, nil
	}

	if foundAllow {
		return types.Decision{
			Outcome:  types.Allow,
			Reason:   "all policies allow this action",
			Source:   "composite",
			Severity: "info",
			Steps:    steps,
		}, nil
	}

	return types.Decision{
		Outcome:  cp.defaultOutcome,
		Reason:   "no policy rule matched; using default outcome",
		Source:   "carrel",
		Severity: "info",
		Steps:    steps,
	}, nil
}

// BasePolicy implements common policy functionality.
type BasePolicy struct {
	name   string
	source string
	rules  []PolicyRule
}

// PolicyRule is a single rule within a policy.
type PolicyRule struct {
	ID      string
	Effect  types.Outcome
	Reason  string
	MatchFn func(ctx context.Context, action types.Action) bool
}

// NewBasePolicy creates a new base policy.
func NewBasePolicy(name, source string) *BasePolicy {
	return &BasePolicy{
		name:   name,
		source: source,
	}
}

// AddRule appends a rule to the policy.
func (bp *BasePolicy) AddRule(rule PolicyRule) {
	bp.rules = append(bp.rules, rule)
}

// Decide evaluates all rules in order; first match wins.
func (bp *BasePolicy) Decide(ctx context.Context, action types.Action) (types.Decision, error) {
	for _, rule := range bp.rules {
		if rule.MatchFn != nil && rule.MatchFn(ctx, action) {
			return types.Decision{
				Outcome:  rule.Effect,
				Reason:   rule.Reason,
				RuleID:   rule.ID,
				Source:   bp.source,
				Severity: severityFor(rule.Effect),
			}, nil
		}
	}

	return types.Decision{
		Outcome:  types.Allow,
		Reason:   fmt.Sprintf("no %s rule matched", bp.name),
		Source:   bp.source,
		Severity: "info",
	}, nil
}

func severityFor(o types.Outcome) string {
	switch o {
	case types.Deny:
		return "high"
	case types.Ask:
		return "warn"
	default:
		return "info"
	}
}
