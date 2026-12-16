# ADR 0001：Go 运行时与 Harness-first 依赖选择

- 状态：Accepted（P0，2026-12-16）
- 上下文：`R00F00SP01`，用 Go 重写 HOS-LS 为 Harness-first AI 代码审计工具。

## 决策

1. **v1 只用 Go**，不采用 Go + Rust 双栈。目标平台 Linux/macOS/Windows，优先单二进制；构建与发布在 CI 固定 Go 工具链版本。
2. **Harness-first**：显式工作流状态机驱动工具调用、事件日志、finding 合同、独立验证、基线、预算和报告；不使用 Eino、LangChainGo、ADK 等通用 agent 框架作为核心运行时。
3. **外部 SAST 不重写**：Semgrep/Bandit/CodeQL 通过显式参数子进程调用（无 shell 拼接、超时、取消、SARIF 解析）；缺失/失败记 `not_run`/`tool_error`。
4. **AI provider**：先实现 OpenAI 兼容 HTTP 客户端（可用标准库 `net/http`，必要时再引入 `openai/openai-go`）；真实调用 opt-in，测试使用本地 mock server；密钥只在配置/环境读取，不写工件。
5. **MCP**：优先使用官方 `modelcontextprotocol/go-sdk`，锁定版本；不双轨维护另一个 MCP SDK。MCP 只暴露受控工具与只读 `harness_inspect`。
6. **配置与 CLI**：YAML 使用稳定解析库（如 `gopkg.in/yaml.v3`）并严格校验未知键；CLI 在子命令很少时优先标准库 `flag`，若命令/帮助复杂度上升再引入 `spf13/cobra`（P1 记录决定）。
7. **暂不引入 tree-sitter/RAG/向量库/数据库/重型插件框架**：v1 深度分析依赖外部 SAST 与受控 AI verifier；内置规则使用 RE2 兼容正则与必要的文件/行级校验。
8. **发布**：P5 再用 GoReleaser 或等价 GitHub Actions 矩阵生成跨平台二进制与 checksums；在 parity gate 通过前不创建正式版本 tag。

## 为什么不是 Rust

- v1 核心是 CLI/CI 编排、HTTP/JSON、子进程、并发与工件，Go 的标准库与构建/交叉发布成本更低，利于从 11 万行 Python 快速收敛；
- Rust 的类型系统与性能优秀，但会增加重写周期与团队维护成本；当前没有必须使用 Rust 的性能证据。若未来基准显示 Go 无法满足明确硬指标，再以独立 ADR 评估局部优化。

## 版本与 Legacy 策略

- `R00F00SP01` 是本次 Go 重写工作包与首期交付的统一节点编号；不修改旧 Python `0.3.16 / R00F03SP16` 的版本和 release。
- Go 脚手架阶段不创建公开 tag；parity 验收通过后按发布规范确定首个正式 Go 版本 tag，历史 tag/release 保持不可变。
- P6 切换时从旧基线创建 `legacy/python-0.3.x` 冻结分支，再从 `main` 删除 legacy Python 产品代码；旧能力不再默认兼容。

## 后果

- 正面：依赖少、日志/工件/审批边界可控、Go 二进制分发简单、legacy 可回退；
- 代价：v1 暂不保留旧 RAG/7-Agent/PoC/远程硬件与旧配置兼容，需在 release note/parity 矩阵明确告知。
