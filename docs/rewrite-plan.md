# R00F00SP01：HOS-LS Go Harness-first 重写计划

> 更新：2026-12-18。状态：P0–P6 全部实现；`main` 已切换为 Go 产品（`v0.0.1`）；`R00F00SP01` annotated tag 与 GitHub Release 已发布（6 平台二进制、checksums、演示视频与 poster）；`legacy/python-0.3.x` 冻结于 Python `0.3.16`。
> 节点标识：`R00F00SP01`。原 Python 版本 `0.3.16 / R00F03SP16` 保留为 legacy 基线；本文件不改变既有指标与成本口径。
> 后续 H4（工具闭环、只读运行观察与 MCP 只读接入）已随 `v0.1.0` / `R00F01SP00` 发布；H5a（存储结果重出报告）已随 `v0.2.0` / `R00F02SP00` 发布；H5b（MCP 只读 `harness_result`）已随 `v0.3.0` / `R00F03SP00` 发布。记录见 [harness-productization-plan.md](harness-productization-plan.md)。

## 1. 重写目标

把 HOS-LS 从历史迭代形成的 Python 单体扫描器，重写为 **Go 实现的 Harness-first AI 代码审计工具**：

- Harness 是主干：受控工具调用、可回放事件、独立验证、结构化 findings、基线、预算与报告；
- 静态规则、外部 SAST（Semgrep/Bandit/CodeQL）、AI provider 都是 Harness 的工具/工作流；
- 输出可审计证据，不把“工具未运行”“AI 未确认”“没有问题”混为一谈；
- 默认离线可运行；AI、外部工具、动态执行均显式 opt-in；
- 单二进制、依赖少、跨平台构建，便于 CI、coding agent 与 MCP 客户端接入。

调研详情见 [rewrite-research.md](rewrite-research.md)，能力取舍见 [parity-matrix.md](parity-matrix.md)，语言与依赖决策见 [ADR 0001](adr/0001-go-runtime.md)。

## 2. 原目标与原实现基线（摘要）

- 原产品定位：面向被 SAST 告警噪声拖住、正在使用 AI 写代码的 20–200 人研发/安全团队，做「静态规则 → CodeQL/SAST → AI 语义验证」级联审计。
- 原实现：Python 0.3.16；`src/` 348 个文件约 114,124 行，`tests/` 98 个文件约 16,831 行；包含 Click CLI、Scanner、规则/分析器、80 个 AI 文件（含 7-Agent 流水线）、报告、依赖/供应链、NVD、ecatsl、远程扫描、插件与可选 Harness/MCP。
- 既有资产与约束必须保留：
  - 小样本 50 对 RepoPairBench 子集：确认率 42%（21/50）、高危识别 54%（27/50）、patched 误报 28%（14/50）、Pair-Correct 26%（13/50）；
  - 成本约 1/5 是 2026-08-16 单次账单记录（按标价预估 ¥25.4 / 实际 ¥5.02），不是普遍保证；原始证据仍待归档；
  - 发布遵循 Conventional Commits、DCO、短分支 PR、`R00F00SP00` 编号与不可变历史 tag。
- 主要问题：研究性模块与产品路径混杂、多套 AI 编排/依赖框架、配置与开关漂移、部分路径未接线；Harness 目前是旧扫描器外的可选包装，不是产品核心。

## 3. v1 范围

### 3.1 保留

| 能力 | v1 交付 |
| --- | --- |
| CLI `scan` | 确定性静态规则扫描（SQL/命令注入/XSS/硬编码凭证等）；`--static-only`、忽略规则、目标白名单、超时/并发 |
| CLI `audit` | Harness 工作流：`diff-review`、`unit-review`；显式预算/成本/耗时前置确认 |
| 工具 | 只读 `fs_read`/`fs_list`/`grep`、`static_scan`、`external_sast`、`dependency_scan`、`ai_review`/`ai_verify`、`report_write`；默认禁止任意 shell/目标代码执行 |
| SAST 级联 | Semgrep/Bandit/CodeQL 外部命令适配；缺失/超时/失败记 `not_run`/`tool_error`，不伪装为空结果 |
| AI | OpenAI 兼容 HTTP provider；schema 校验、重试、行号/片段验证；独立 verifier 使用新上下文；本地 mock 用于测试 |
| Findings | 状态 `confirmed`/`needs_validation`/`rejected`/`not_run`；证据、攻击路径/影响、修复建议；稳定 finding id |
| Baseline | 文件内容 ID + finding 指纹；diff review 不重复报告未变化的旧问题 |
| Harness | 仅追加 `events.jsonl`、`manifest.json`、`result.json`、sha256、replay/inspect、completed 幂等 resume、failed 重试、取消/预算状态 |
| MCP | stdio server/client；受控 `security_scan`/audit 工具与只读 `harness_inspect`；闭合 schema、allowed roots、协议 stdout 纯净 |
| Skill | 内置 `SKILL.md` 风格文档 + JSON schema/提示词资源；支持工作流选择、权限声明、输出合同；不执行 skill 携带的任意脚本 |
| 报告 | JSON、SARIF、Markdown；schema_version；密钥与敏感运行数据脱敏 |

### 3.2 推迟或删除

- 旧 7-Agent 多智能体、RAG/向量库/Neo4j/embedding/本地训练/prompt evolution；
- chat/TUI/panel、远程 SSH/串口/蓝牙、ecatsl/DCAV/P0 研究脚本；
- 动态 PoC/沙箱执行、自动 exploit 生成；
- 旧 Python 插件体系、未接线配置与重复模块。

以上在 [parity-matrix.md](parity-matrix.md) 中逐个登记为 `defer` 或 `drop`，不默认承诺兼容旧 Harness 工件/配置。

## 4. 目标结构

```text
go.mod / go.sum
cmd/hos-ls/main.go
internal/
  config/        严格配置加载、环境变量、未知键报错
  domain/        Finding/Evidence/Location/Status、schema 版本、错误码
  harness/       运行状态机、工具注册、事件日志、工件、resume/replay/inspect
  workflow/      diff-review、unit-review 与预算控制
  tools/         fs、grep、static、external_sast、dependency、report
  provider/      AI provider 接口、OpenAI 兼容 HTTP、mock
  rules/         内置规则与规则加载（RE2 兼容）
  report/        JSON/SARIF/Markdown
  mcp/           MCP stdio 接入
  skills/        内置/受控 Skill 文档与 schema
tests/functional/ tests/fixtures/
docs/rewrite-plan.md docs/rewrite-research.md docs/parity-matrix.md docs/adr/0001-go-runtime.md
```

架构约束：
- 核心流程为显式状态机，不使用通用 agent 框架；模型只负责结构化推理/验证节点；
- 工具注册表统一参数闭合校验、根目录策略、超时与取消；外部进程无 shell 拼接；
- 全部报告/工件带 `schema_version`；运行工件默认 `.hos-ls/runs/` 或 `artifacts/` 并忽略；
- 生产代码不依赖 Python；开发期可选 Playwright 录像脚本不进入产品运行时。

## 5. 调研到的可复用开源实践

2026-12-16 快照：
- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)（约 88.1k，MIT）：unit/diff review、六阶段审计、独立复核、findings JSON/SARIF、baseline、覆盖台账、预算/容器边界；本文借鉴设计原则，不复制 Node 实现。
- [anthropics/skills](https://github.com/anthropics/skills)（约 208.6k）：Agent Skills 约定（含 `mcp-builder`、`skill-creator`）；参考 `SKILL.md` 与工具契约设计。
- [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk)（约 5.5k）：官方 Go MCP SDK，MCP 首选依赖（锁版本）；[mark3labs/mcp-go](https://github.com/mark3labs/mcp-go)（约 9.3k）仅作备选对照。
- [cloudwego/eino](https://github.com/cloudwego/eino)（约 13.9k）、[google/adk-go](https://github.com/google/adk-go)（约 9.1k）：只作 Go agent 架构参考，v1 不依赖框架编排。
- [openai/openai-go](https://github.com/openai/openai-go)（约 3.6k）：OpenAI 兼容 provider 候选；[spf13/cobra](https://github.com/spf13/cobra)（约 45k）：CLI 候选；[goreleaser/goreleaser](https://github.com/goreleaser/goreleaser)（约 16.2k）：发布候选。
- [securego/gosec](https://github.com/securego/gosec)（约 9k）、[aquasecurity/trivy](https://github.com/aquasecurity/trivy)（约 40k）、[semgrep/semgrep](https://github.com/semgrep/semgrep)（约 18k）、[github/codeql](https://github.com/github/codeql)（约 10.5k）：安全工具与外部 SAST 架构参考。

## 6. 阶段、PR 与 Release

| 阶段 | 内容 | 交付与门禁 | 发布处理 |
| --- | --- | --- | --- |
| P0（文档 PR） | 调研落地、重写计划、ADR、parity 矩阵；更新产品/发布/harness 文档与 README | 文档审阅通过；DCO、PR 检查通过 | 不升旧 Python 版本、不打 tag |
| P1 | Go 工具链/模块/最小 CLI/严格配置/schema；新增 go CI（gofmt、go vet、go test、race、构建） | `go test ./...` 全绿；不破坏旧 CI | 不发布 tag |
| P2 | 发现/忽略/白名单、内置规则、fixture 正反例、JSON/SARIF/Markdown、golden 测试 | `scan --static-only` 黑盒回归 | 不发布 tag |
| P3a | Harness 事件/工件/哈希/inspect/completed 幂等 resume/failed 重试；`security_scan` 工具注册与 allowed roots 策略 | 损坏/缺失/非法 run id/越界/失败重试测试；`scan --harness` 与 `harness inspect|resume|tools` | 不发布 tag |
| P3b | 只读 `fs_list`/`fs_read`/`grep` 工具；外部 SAST（Semgrep/Bandit/CodeQL）adapter；OpenAI 兼容 HTTP provider + 本地 mock 测试 | 越界/坏参数/二进制跳过；工具缺失 `not_run`、超时/坏输出 `tool_error`；SARIF/Bandit JSON 解析；provider HTTP/错误/取消测试 | 不发布 tag |
| P3c | 独立 verifier、diff-review/unit-review 工作流、baseline | 已实现：独立消息上下文、严格 JSON/行号/片段校验、预算/失败降级、稳定指纹基线过滤；`audit` CLI 支持 `--ai`/`--harness`/`--baseline`/`--write-baseline` | 不发布 tag |
| P4 | MCP stdio（官方 Go SDK v1.3.1，Go 1.23 兼容）、`security_scan`/`audit_review`/只读 `harness_inspect`、闭合 schema、allowed roots、内置 `security-audit` Skill 包 | MCP 工具列表/调用/越界拒绝/额外参数拒绝/只读 inspect/真实 stdio JSON-RPC smoke | 不发布 tag |
| P5a | 跨平台候选构建（linux/darwin/windows x amd64/arm64）、checksums、Go 功能 smoke（CLI/静态/报告/Harness/audit/mock AI/baseline/skills/MCP） | 6 平台交叉编译成功；smoke 9/9；`go-release.yml` workflow_dispatch 仅上传候选工件 | 不创建 tag/release |
| P5b | parity 收口：`requirements.txt`/`package.json` 依赖供应链检查（typosquat/弃用/未锁定）；外部 SAST 并入 `audit --sast`（Semgrep/Bandit/CodeQL，`not_run`/`tool_error` 不伪装）；coverage 记录 sast 状态 | 依赖正反例/忽略 node_modules/行号；audit fake SAST 合并与 `not_run` 测试；功能 smoke 10/10 | 不发布 tag |
| P5c | 数据驱动演示视频（消费真实 smoke 报告，无硬编码）；parity 矩阵最终复核 | 已实现：`scripts/record_go_functional_demo.py` 从 `artifacts/go-functional-report.json` 动态渲染 dashboard/poster 并录制 webm；本轮 10/10 checks 实跑 | parity 未过不建正式 tag |
| P6 | 建立 `legacy/python-0.3.x` 冻结分支；删除 main 上旧 Python 源码/测试/旧发布脚本；切换 README/Docker/release/claims 守卫；Go `0.0.1 / R00F00SP01` 正式发布 | 已完成：legacy 分支指向 Python `0.3.16`；main 仅保留 Go 产品；`check_go_release.py`/Go CI/Go release workflow 已切换；tag `R00F00SP01` 与 GitHub Release 已发布，资产含 6 平台二进制、checksums、video、poster | Go 首个正式版本 v0.0.1 / R00F00SP01；历史 tag/release 不改写 |

每个节点独立分支/PR；Conventional Commits；DCO `-s`；合并后删除分支。Go 门禁：`gofmt -l` 无输出、`go vet ./...`、`go test ./...`、Linux `go test -race ./...`；新增依赖需锁版本并说明原因。

## 7. 安全、质量与指标约束

- 安全边界：默认只读源码；工具输出和工件脱敏；禁止 shell 注入；v1 不执行目标代码/动态 PoC；外部命令显式参数、超时、取消。
- 验证：静态规则正反例；外部工具缺失/超时/崩溃状态；mock LLM 超时/非法 JSON/行号越界/重试；Harness resume 幂等与损坏拒绝；MCP 协议纯净与路径逃逸拒绝；独立 verifier 不复用发现者上下文。
- 指标纪律：保留 50 对指标与成本边界；重写未实测前不宣称更快/更省/更准；新增数字必须给出样本、分母、环境与原始记录。
- 主要风险：Go 工具链当前未安装；MCP/SDK API 变动；CI 无 CodeQL；模型成本波动。缓解：固定版本、fake runner、本地 mock、预算前置、legacy 分支回退。
