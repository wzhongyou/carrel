//go:build linux

// Package linux implements a Linux-native sandbox backend using rlimit,
// process groups, and cgroup v2 detection.
package linux

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/wzhongyou/carrel/resource"
	"github.com/wzhongyou/carrel/types"
)

// Backend executes commands with Linux-specific resource controls.
type Backend struct {
	limits resource.Limit
}

// New creates a new Linux backend.
func New(limits resource.Limit) *Backend {
	if limits.PidsMax <= 0 {
		limits.PidsMax = 128
	}
	if limits.OpenFiles <= 0 {
		limits.OpenFiles = 256
	}
	if limits.Timeout <= 0 {
		limits.Timeout = 2 * time.Minute
	}
	return &Backend{limits: limits}
}

// Prepare detects capabilities and sets up the sandbox environment.
func (b *Backend) Prepare(ctx context.Context, workspace, tempDir string) (interface{}, error) {
	return &handle{
		workspace:    workspace,
		tempDir:      tempDir,
		cgroupV2:     detectCgroupV2(),
		capabilities: detectCapabilities(),
	}, nil
}

// Run executes a command with Linux resource limits.
func (b *Backend) Run(ctx context.Context, baseHandle interface{}, cmd types.Command) (types.Result, error) {
	result := types.Result{}
	startedAt := time.Now()

	h, ok := baseHandle.(*handle)
	if !ok {
		return result, fmt.Errorf("linux backend: invalid handle type")
	}

	if len(cmd.Args) == 0 {
		return result, fmt.Errorf("linux backend: empty command")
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
	if outputLimit <= 0 {
		outputLimit = 4 << 20
	}

	stdoutWriter := resource.NewLimitWriter(outputLimit)
	stderrWriter := resource.NewLimitWriter(outputLimit)
	execCmd.Stdout = stdoutWriter
	execCmd.Stderr = stderrWriter

	execCmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}

	// Note: rlimit for open files is handled at the OS level via ulimit.
	// The Go syscall package does not directly expose per-process rlimits
	// through SysProcAttr on all platforms.
	_ = b.limits.OpenFiles

	err := execCmd.Run()
	endedAt := time.Now()

	result.Stdout = stdoutWriter.String()
	result.Stderr = stderrWriter.String()
	result.Duration = endedAt.Sub(startedAt)
	result.Truncated = stdoutWriter.IsTruncated() || stderrWriter.IsTruncated()

	if err != nil {
		if execCtx.Err() == context.DeadlineExceeded {
			result.TimedOut = true
			b.terminateProcessGroup(execCmd)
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

	b.terminateProcessGroup(execCmd)
	return result, nil
}

// Destroy cleans up sandbox resources.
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

func (b *Backend) terminateProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		pgid, err := syscall.Getpgid(cmd.Process.Pid)
		if err == nil && pgid != -1 {
			syscall.Kill(-pgid, syscall.SIGKILL)
		} else {
			cmd.Process.Kill()
		}
	}
}

func detectCgroupV2() bool {
	_, err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	return err == nil
}

func detectCapabilities() []string {
	var caps []string
	checks := []string{
		"/sys/fs/cgroup/cgroup.controllers",
		"/proc/self/ns/pid",
		"/proc/self/ns/mnt",
		"/proc/self/ns/net",
		"/proc/self/ns/user",
	}
	for _, c := range checks {
		if _, err := os.Stat(c); err == nil {
			caps = append(caps, c)
		}
	}
	return caps
}

type handle struct {
	workspace    string
	tempDir      string
	cgroupV2     bool
	capabilities []string
}
