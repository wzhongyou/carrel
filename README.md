# Carrel

[![Go Version](https://img.shields.io/badge/Go-%3E%3D%201.21-00ADD8?style=flat&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/wzhongyou/carrel.svg)](https://pkg.go.dev/github.com/wzhongyou/carrel)

面向 Go Agent 开发者的轻量级安全沙箱基础库。零外部依赖，`go mod` 即用。

> Carrel — 图书馆或实验室中的独立研究隔间，安静、专注、安全隔离。正契合 Agent 沙箱的核心定位。

## 特性

- **Allow / Ask / Deny 策略引擎** — deny 优先，策略可组合，内置安全默认值
- **三档安全 Profile** — `read-only` / `workspace-write` / `break-glass`
- **50+ 内置命令规则** — 只读、构建/测试、写入、网络、高危命令分类
- **文件系统保护** — workspace 边界、symlink 校验、敏感路径默认拒绝（`.env*`、`~/.ssh`、`.git/hooks` 等）
- **网络管控** — 默认关闭，域名 allowlist，私网/metadata IP 防护
- **审批系统** — 会话级缓存，支持 allow/deny once/session
- **结构化审计** — JSONL / 内存 / hook 三种实现
- **Process Backend** — 零依赖，适用于测试和受信环境
- **Linux Backend** — rlimit、进程组、cgroup v2 检测
- **资源限制** — 超时、输出截断、进程组清理
- **Explain API** — 追踪每项决策的原因链路

## 安装

```bash
go get github.com/wzhongyou/carrel
```

## 快速开始

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    "github.com/wzhongyou/carrel"
)

func main() {
    workspace, _ := os.Getwd()

    sb, err := carrel.New(carrel.Config{
        Profile:   carrel.ProfileWorkspaceWrite,
        Workspace: workspace,
        Network: carrel.NetworkPolicy{
            Default:      carrel.Deny,
            AllowDomains: []string{"proxy.golang.org", "sum.golang.org"},
        },
    })
    if err != nil {
        log.Fatal(err)
    }
    defer sb.Close(context.Background())

    result, err := sb.Run(context.Background(), carrel.Command{
        Args: []string{"go", "test", "./..."},
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Exit: %d  Duration: %v\n", result.ExitCode, result.Duration)
}
```

也可以只使用策略引擎：

```go
import "github.com/wzhongyou/carrel/policy"

decision, _ := policy.ComposePolicies(
    policy.BuiltinCommandPolicy(),
).Decide(ctx, carrel.Action{
    Kind: carrel.ActionExec,
    Exec: &carrel.ExecAction{Args: []string{"sudo", "rm", "-rf", "/"}},
})
fmt.Println(decision.Outcome) // deny
```

## 包结构

```
carrel/
├── carrel.go, api.go, session.go, runner.go   # 顶层 API 和执行管线
├── types/                                      # 核心协议类型
├── policy/                                     # Policy 接口 + 命令/文件/网络策略
├── approval/                                   # Approver 接口 + 会话缓存
├── audit/                                      # JSONL / 内存 / hook 审计
├── backend/
│   ├── process/                                # 零依赖 os/exec 后端
│   └── linux/                                  # Linux rlimit + cgroup v2 后端
├── fs/                                         # 路径归一化、symlink、文件日志
├── resource/                                   # 资源限制与监控
└── examples/                                   # 示例
```

## 安全 Profile

| Profile | 读 | 写 | 网络 | 外部文件 | 适用场景 |
|---------|-----|-----|------|----------|----------|
| `read-only` | Workspace | 禁止 | 禁止 | 禁止 | 代码审查、分析 |
| `workspace-write` | Workspace | Workspace | 默认禁止 | Ask | Coding Agent（默认） |
| `break-glass` | 允许 | 允许 | Ask | Ask | 显式提权（需审计） |

## 内置策略

### 命令

- **禁止**: `sudo`、`su`、`mount`、`chmod`、`iptables`、`systemctl`、`kill`、`nc`、`ssh-keygen`、`tcpdump`、`strace`、`gdb` ...
- **允许**: `ls`、`cat`、`git status`、`git diff`、`grep`、`go build`、`go test`、`npm test`、`cargo build` ...
- **需审批**: `rm`、`mv`、`git push`、`git commit`、`curl`、`wget`、`pip install` ...

### 文件

- **受保护**: `.env*`、`.git/config`、`.git/hooks/`、`~/.ssh/`、`~/.aws/`、`~/.gnupg/`、Docker socket、`/proc`、`/sys`
- **边界控制**: 路径经 symlink 归一化校验，越界访问触发审批

### 网络

- 默认全部禁止；私网（RFC1918）、localhost、link-local、metadata IP（169.254.169.254）、Unix socket 自动拒绝
- 支持按域名 allowlist/denylist 配置

## 测试

```bash
go test ./... -v -race          # 全部测试
go test ./policy/ -v            # 策略测试
go run examples/basic/main.go   # 基础示例
```

## 路线图

| 版本 | 重点 |
|------|------|
| **v1.0** ✅ | I/O 协议、Policy、Runner、Process Backend、Audit、Approver、Explain、默认 Profile |
| **v1.1** | 复合 shell 解析、文件变更日志/回滚、网络代理、更多命令规则 |
| **v1.2** | Linux namespace 隔离（mount/pid/net/user）、cgroups v2、seccomp、Landlock |
| **v1.3** | OCI backend、remote worker、OpenTelemetry bridge、CLI 工具 |
| **v2.0** | 协议稳定化、沙箱池、多租户策略、调度 |

完整设计见 [docs/carrel-design.md](docs/carrel-design.md)。

## 安全声明

Carrel 旨在降低 AI Agent 执行不可信操作的风险，但并非绝对安全边界：

- **Process backend** 不提供隔离，仅适用于测试和受信环境
- **Linux backend** 隔离强度依赖内核能力和配置
- 不承诺抵御内核漏洞、宿主 root 攻击或硬件侧信道
- `break-glass` profile 显式解除保护，必须审计

## License

MIT — 详见 [LICENSE](LICENSE)。

## 致谢

设计参考了主流 Agent 沙箱机制，包括 [Claude Code](https://claude.ai/code)、[Codex CLI](https://github.com/openai/codex)、[OpenCode](https://github.com/opencode-ai/opencode)。
