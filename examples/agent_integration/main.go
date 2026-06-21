// Agent integration example: demonstrates how an AI Agent framework
// would use carrel for policy decisions, approval, execution, and audit.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/wzhongyou/carrel"
	"github.com/wzhongyou/carrel/approval"
	"github.com/wzhongyou/carrel/audit"
)

func main() {
	workspace, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}

	// Use in-memory audit so we can display the trail at the end
	auditStore := audit.NewMemoryAuditor()

	// Create an interactive approver that simulates a user
	approver := &approval.InteractiveApprover{
		AllowFn: func(ctx context.Context, req carrel.ApprovalRequest) (carrel.ApprovalResponse, error) {
			fmt.Printf("\n=== APPROVAL REQUIRED ===\n")
			fmt.Printf("Action: %v\n", req.Action.Exec.Args)
			fmt.Printf("Prompt: %s\n", req.Prompt)
			fmt.Printf("Reason: %s\n", req.Decision.Reason)
			fmt.Println("Simulating user: ALLOW ONCE")
			return carrel.ApprovalResponse{
				RequestID: req.Envelope.RequestID,
				Decision:  "allow",
				Scope:     "once",
				Reason:    "user approved via interactive prompt",
				ActorID:   "test-user",
			}, nil
		},
	}

	// Create sandbox with all components
	sb, err := carrel.New(carrel.Config{
		Profile:   carrel.ProfileWorkspaceWrite,
		Workspace: workspace,
		Approver:  approval.NewMemoryApprover(approver),
		Auditor:   auditStore,
		Network: carrel.NetworkPolicy{
			Default:       carrel.Deny,
			AllowDomains:  []string{"proxy.golang.org", "github.com"},
			DenyPrivateIP: true,
		},
	})
	if err != nil {
		log.Fatalf("Failed to create sandbox: %v", err)
	}
	defer sb.Close(context.Background())

	ctx := context.Background()

	// Simulate typical Agent tool calls
	tasks := []struct {
		description string
		args        []string
	}{
		{"Read-only command (auto-allowed)", []string{"ls", "-la"}},
		{"Build command (auto-allowed)", []string{"go", "version"}},
		{"Write operation (needs approval)", []string{"touch", "/tmp/test-carrel.txt"}},
	}

	for _, task := range tasks {
		fmt.Printf("\n--- Task: %s ---\n", task.description)
		fmt.Printf("Command: %v\n", task.args)

		// First, check what the policy says
		action := carrel.Action{
			Kind: carrel.ActionExec,
			Exec: &carrel.ExecAction{
				Args:   task.args,
				Intent: task.description,
			},
		}

		decision, err := sb.Decide(ctx, action)
		if err != nil {
			fmt.Printf("  Policy error: %v\n", err)
			continue
		}
		fmt.Printf("  Policy decision: %s (%s)\n", decision.Outcome, decision.Reason)

		if decision.Outcome == carrel.Deny {
			fmt.Println("  SKIPPED: Denied by policy")
			continue
		}

		// Execute the command
		result, err := sb.Run(ctx, carrel.Command{Args: task.args})
		if err != nil {
			fmt.Printf("  Execution error: %v\n", err)
			continue
		}

		fmt.Printf("  Exit code: %d\n", result.ExitCode)
		fmt.Printf("  Duration: %v\n", result.Duration)
		if result.TimedOut {
			fmt.Println("  WARNING: Command timed out")
		}
		if result.Truncated {
			fmt.Println("  WARNING: Output was truncated")
		}
		if result.Stdout != "" {
			output := result.Stdout
			if len(output) > 200 {
				output = output[:200] + "..."
			}
			fmt.Printf("  Output: %s", output)
		}
	}

	// Display audit trail
	fmt.Println("\n=== Audit Trail ===")
	events := auditStore.Events()
	for i, e := range events {
		cmdStr := ""
		if len(e.Command) > 0 {
			for j, c := range e.Command {
				if j > 0 {
					cmdStr += " "
				}
				cmdStr += c
			}
		}
		fmt.Printf("[%d] %s | %s | %s | %s | cmd=%s\n",
			i+1, e.Time.Format("15:04:05"), e.Kind, e.Decision, e.Reason, cmdStr)
	}
	fmt.Printf("\nTotal audit events: %d\n", len(events))
}
