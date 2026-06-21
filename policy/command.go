package policy

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/wzhongyou/carrel/types"
)

// BuiltinCommandPolicy returns a policy with sensible command defaults for AI Agents.
func BuiltinCommandPolicy() *BasePolicy {
	p := NewBasePolicy("command", "builtin")

	// ── High-risk commands: always deny ──────────────────────────
	highRiskCmds := []struct {
		cmd    string
		reason string
	}{
		{"sudo", "elevated privilege execution is forbidden"},
		{"su", "user switching is forbidden"},
		{"mount", "filesystem mount is forbidden"},
		{"umount", "filesystem unmount is forbidden"},
		{"mkfs", "filesystem creation is forbidden"},
		{"dd", "raw device access is forbidden"},
		{"fdisk", "disk partitioning is forbidden"},
		{"parted", "disk partitioning is forbidden"},
		{"chown", "ownership change on system paths is forbidden"},
		{"chmod", "permission change on system paths is forbidden"},
		{"chattr", "attribute change is forbidden"},
		{"setfacl", "ACL modification is forbidden"},
		{"iptables", "firewall modification is forbidden"},
		{"nft", "firewall modification is forbidden"},
		{"systemctl", "system service control is forbidden"},
		{"service", "system service control is forbidden"},
		{"kill", "sending signals to arbitrary processes is forbidden"},
		{"pkill", "killing arbitrary processes is forbidden"},
		{"reboot", "system reboot is forbidden"},
		{"shutdown", "system shutdown is forbidden"},
		{"halt", "system halt is forbidden"},
		{"poweroff", "system poweroff is forbidden"},
		{"passwd", "password modification is forbidden"},
		{"crontab", "scheduled task modification is forbidden"},
		{"at", "scheduled task modification is forbidden"},
		{"ssh-keygen", "SSH key generation in sandbox is forbidden"},
		{"ssh-keyscan", "SSH key scanning is forbidden"},
		{"nc", "arbitrary network connections via netcat are forbidden"},
		{"ncat", "arbitrary network connections via netcat are forbidden"},
		{"socat", "arbitrary network relay is forbidden"},
		{"tcpdump", "packet capture is forbidden"},
		{"tshark", "packet capture is forbidden"},
		{"wireshark", "packet capture is forbidden"},
		{"strace", "system call tracing of other processes is forbidden"},
		{"ptrace", "process tracing is forbidden"},
		{"gdb", "debugger attachment is forbidden"},
	}

	for _, c := range highRiskCmds {
		cmd := c
		p.AddRule(PolicyRule{
			ID:     "cmd-deny-" + cmd.cmd,
			Effect: types.Deny,
			Reason: cmd.reason + " (" + cmd.cmd + ")",
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionExec || a.Exec == nil {
					return false
				}
				return commandMatches(a.Exec, cmd.cmd)
			},
		})
	}

	// ── Destructive commands: deny ───────────────────────────────
	p.AddRule(PolicyRule{
		ID:     "cmd-deny-rm-rf-root",
		Effect: types.Deny,
		Reason: "rm -rf on root or system paths is forbidden",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionExec || a.Exec == nil {
				return false
			}
			return isDestructiveRm(a.Exec)
		},
	})

	// ── Read-only commands: allow ────────────────────────────────
	readOnlyCmds := []string{
		"ls", "pwd", "echo", "cat", "head", "tail", "less", "more",
		"git status", "git diff", "git log", "git show", "git branch",
		"grep", "find", "which", "type", "command", "env", "printenv",
		"whoami", "id", "uname", "hostname", "date", "wc", "sort",
		"uniq", "cut", "tr", "go version", "go env", "go doc", "go list",
		"go vet", "file", "stat", "readlink", "realpath", "basename", "dirname",
		"node --version", "npm --version", "python --version", "python3 --version",
		"tree",
	}

	for _, c := range readOnlyCmds {
		cmd := c
		p.AddRule(PolicyRule{
			ID:     "cmd-allow-ro-" + sanitizeID(cmd),
			Effect: types.Allow,
			Reason: "read-only or informational command: " + cmd,
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionExec || a.Exec == nil {
					return false
				}
				return commandMatches(a.Exec, cmd)
			},
		})
	}

	// ── Build/test commands: allow ───────────────────────────────
	buildCmds := []string{
		"go build", "go test", "go vet", "go fmt", "go mod tidy",
		"go generate", "go run",
		"npm test", "npm run build", "npm install", "npm ci",
		"npx", "yarn", "pnpm",
		"cargo build", "cargo test", "cargo check", "cargo clippy",
		"cargo fmt", "make",
	}

	for _, c := range buildCmds {
		cmd := c
		p.AddRule(PolicyRule{
			ID:     "cmd-allow-build-" + sanitizeID(cmd),
			Effect: types.Allow,
			Reason: "build/test command: " + cmd,
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionExec || a.Exec == nil {
					return false
				}
				return commandMatches(a.Exec, cmd)
			},
		})
	}

	// ── Write commands: ask ─────────────────────────────────────
	writeCmds := []string{
		"rm", "rmdir", "mv", "cp", "touch", "mkdir", "tee",
		"git add", "git rm", "git mv",
		"git commit", "git merge", "git rebase",
		"git push", "git fetch", "git pull", "git clone",
		"sed", "awk", "perl",
	}

	for _, c := range writeCmds {
		cmd := c
		p.AddRule(PolicyRule{
			ID:     "cmd-ask-write-" + sanitizeID(cmd),
			Effect: types.Ask,
			Reason: "write operation: " + cmd,
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionExec || a.Exec == nil {
					return false
				}
				return commandMatches(a.Exec, cmd)
			},
		})
	}

	// ── Network commands: ask ────────────────────────────────────
	networkCmds := []string{
		"curl", "wget",
		"git clone", "git fetch", "git pull", "git push",
		"pip install", "pip3 install",
		"npm install", "npm publish",
		"cargo install", "cargo publish",
		"go get", "go install",
		"ssh", "sftp", "scp", "rsync",
	}

	for _, c := range networkCmds {
		cmd := c
		p.AddRule(PolicyRule{
			ID:     "cmd-ask-network-" + sanitizeID(cmd),
			Effect: types.Ask,
			Reason: "network operation: " + cmd,
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionExec || a.Exec == nil {
					return false
				}
				return commandMatches(a.Exec, cmd)
			},
		})
	}

	// ── Shell execution: ask ─────────────────────────────────────
	p.AddRule(PolicyRule{
		ID:     "cmd-ask-shell",
		Effect: types.Ask,
		Reason: "shell execution is higher risk; prefer structured args",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionExec || a.Exec == nil {
				return false
			}
			return a.Exec.Shell != ""
		},
	})

	return p
}

func commandMatches(exec *types.ExecAction, pattern string) bool {
	if len(exec.Args) == 0 {
		return false
	}

	cmdParts := strings.Fields(pattern)
	if len(cmdParts) == 0 {
		return false
	}

	if len(exec.Args) < len(cmdParts) {
		return false
	}

	for i, part := range cmdParts {
		if exec.Args[i] != part {
			return false
		}
	}

	return true
}

func isDestructiveRm(exec *types.ExecAction) bool {
	if len(exec.Args) < 2 {
		return false
	}

	base := filepath.Base(exec.Args[0])
	if base != "rm" {
		return false
	}

	hasRecursive := false
	var target string

	for _, arg := range exec.Args[1:] {
		if arg == "-rf" || arg == "-fr" || arg == "-r" || arg == "-R" || arg == "--recursive" {
			hasRecursive = true
		}
		if !strings.HasPrefix(arg, "-") {
			target = arg
		}
	}

	if hasRecursive {
		dangerPaths := []string{"/", "/*", "/etc", "/bin", "/usr", "/boot", "/home", "/root", "/var", "/opt", "~", "$HOME"}
		cleanTarget := filepath.Clean(target)
		for _, dp := range dangerPaths {
			if cleanTarget == filepath.Clean(dp) {
				return true
			}
		}
	}

	return false
}

// CompoundShellParsing splits a shell command string into sub-commands.
func CompoundShellParsing(cmd string) []string {
	if cmd == "" {
		return nil
	}

	var parts []string
	current := strings.Builder{}
	inQuote := false
	var quoteChar byte

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]

		if (ch == '"' || ch == '\'') && (i == 0 || cmd[i-1] != '\\') {
			if !inQuote {
				inQuote = true
				quoteChar = ch
			} else if ch == quoteChar {
				inQuote = false
			}
		}

		if !inQuote {
			if ch == '\n' || ch == ';' {
				parts = appendPart(parts, current.String())
				current.Reset()
				continue
			}
			if ch == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
				parts = appendPart(parts, current.String())
				current.Reset()
				i++
				continue
			}
			if ch == '|' {
				if i+1 < len(cmd) && cmd[i+1] == '|' {
					parts = appendPart(parts, current.String())
					current.Reset()
					i++
					continue
				}
				parts = appendPart(parts, current.String())
				current.Reset()
				continue
			}
		}

		current.WriteByte(ch)
	}

	parts = appendPart(parts, current.String())
	return parts
}

func appendPart(parts []string, s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return parts
	}
	return append(parts, s)
}

func sanitizeID(cmd string) string {
	id := strings.ReplaceAll(cmd, " ", "-")
	id = strings.ReplaceAll(id, "/", "-")
	id = strings.ReplaceAll(id, ".", "-")
	id = strings.ReplaceAll(id, "--", "-")
	return strings.Trim(id, "-")
}
