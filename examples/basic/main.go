// Basic example: create a sandbox and run a command.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/wzhongyou/carrel"
)

func main() {
	// Get the current working directory as workspace
	workspace, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}

	// Create a sandbox with workspace-write profile
	sb, err := carrel.New(carrel.Config{
		Profile:   carrel.ProfileWorkspaceWrite,
		Workspace: workspace,
	})
	if err != nil {
		log.Fatalf("Failed to create sandbox: %v", err)
	}
	defer sb.Close(context.Background())

	// Run a simple read-only command
	ctx := context.Background()
	result, err := sb.Run(ctx, carrel.Command{
		Args: []string{"echo", "Hello from Carrel sandbox!"},
	})
	if err != nil {
		log.Fatalf("Command failed: %v", err)
	}

	fmt.Printf("Exit code: %d\n", result.ExitCode)
	fmt.Printf("Stdout: %s", result.Stdout)
	if result.Stderr != "" {
		fmt.Printf("Stderr: %s", result.Stderr)
	}
	fmt.Printf("Duration: %v\n", result.Duration)
	fmt.Printf("Audit ID: %s\n", result.AuditID)

	// Check if a command would be denied
	action := carrel.Action{
		Kind: carrel.ActionExec,
		Exec: &carrel.ExecAction{
			Args: []string{"sudo", "rm", "-rf", "/"},
		},
	}
	decision, err := sb.Decide(ctx, action)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("\nPolicy decision for 'sudo rm -rf /': %s\n", decision.Outcome)
	fmt.Printf("Reason: %s\n", decision.Reason)

	// Get explain steps for a command
	action2 := carrel.Action{
		Kind: carrel.ActionExec,
		Exec: &carrel.ExecAction{
			Args: []string{"curl", "https://example.com"},
		},
	}
	steps, err := sb.Explain(ctx, action2)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("\nExplanation for 'curl https://example.com':")
	for _, step := range steps {
		fmt.Printf("  [%s] %s: %s\n", step.Stage, step.Effect, step.Message)
	}
}
