// Package process implements a zero-dependency process backend.
//
// IMPORTANT: This backend provides NO security isolation. It is suitable for
// tests, trusted environments, and scenarios needing only policy/audit/timeout.
// Do NOT use this backend to execute untrusted code.
package process

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/wzhongyou/carrel/resource"
	"github.com/wzhongyou/carrel/types"
)

// Backend executes commands using os/exec with no additional isolation.
type Backend struct {
	limits resource.Limit
}

// New creates a new process backend with the given resource limits.
func New(limits resource.Limit) *Backend {
	if limits.Timeout <= 0 {
		limits.Timeout = 2 * time.Minute
	}
	if limits.OutputBytes <= 0 {
		limits.OutputBytes = 4 << 20
	}
	return &Backend{limits: limits}
}

// Prepare is a no-op for the process backend.
func (b *Backend) Prepare(ctx context.Context, workspace, tempDir string) (interface{}, error) {
	return &handle{
		workspace: workspace,
		tempDir:   tempDir,
	}, nil
}

// Run executes a command using os/exec.
func (b *Backend) Run(ctx context.Context, baseHandle interface{}, cmd types.Command) (types.Result, error) {
	result := types.Result{}
	startedAt := time.Now()

	h, ok := baseHandle.(*handle)
	if !ok {
		return result, fmt.Errorf("process backend: invalid handle type")
	}

	if len(cmd.Args) == 0 {
		return result, fmt.Errorf("process backend: empty command")
	}

	timeout := b.limits.Timeout
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	execCmd := exec.CommandContext(execCtx, cmd.Args[0], cmd.Args[1:]...)

	if cmd.CWD != "" {
		execCmd.Dir = cmd.CWD
	} else {
		execCmd.Dir = h.workspace
	}

	if len(cmd.Env) > 0 {
		execCmd.Env = cmd.Env
	} else {
		execCmd.Env = os.Environ()
	}

	if cmd.Stdin != nil {
		execCmd.Stdin = cmd.Stdin
	}

	outputLimit := b.limits.OutputBytes
	stdoutWriter := resource.NewLimitWriter(outputLimit)
	stderrWriter := resource.NewLimitWriter(outputLimit)

	execCmd.Stdout = stdoutWriter
	execCmd.Stderr = stderrWriter

	execCmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	err := execCmd.Run()
	endedAt := time.Now()

	result.Stdout = stdoutWriter.String()
	result.Stderr = stderrWriter.String()
	result.Duration = endedAt.Sub(startedAt)
	result.Truncated = stdoutWriter.IsTruncated() || stderrWriter.IsTruncated()

	if err != nil {
		if execCtx.Err() == context.DeadlineExceeded {
			result.TimedOut = true
			if execCmd.Process != nil {
				pgid, _ := syscall.Getpgid(execCmd.Process.Pid)
				if pgid != -1 {
					syscall.Kill(-pgid, syscall.SIGKILL)
				}
			}
		}

		if exitErr, ok := err.(*exec.ExitError); ok {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				result.ExitCode = status.ExitStatus()
			} else {
				result.ExitCode = -1
			}
		} else {
			result.ExitCode = -1
		}
	}

	// Clean up process group
	if execCmd.Process != nil {
		pgid, _ := syscall.Getpgid(execCmd.Process.Pid)
		if pgid != -1 {
			syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}

	return result, nil
}

// Destroy cleans up temporary resources.
func (b *Backend) Destroy(ctx context.Context, hdl interface{}) error {
	h, ok := hdl.(*handle)
	if !ok {
		return nil
	}
	if h.tempDir != "" {
		os.RemoveAll(h.tempDir)
	}
	return nil
}

type handle struct {
	workspace string
	tempDir   string
}

// Ensure compatibility
var _ io.Writer = (*resource.LimitWriter)(nil)
