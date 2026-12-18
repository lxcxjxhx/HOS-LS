<div align="center">

# HOS-LS

## Go Harness-first AI 代码审计工具

<img src="https://img.shields.io/badge/Version-v0.3.0-blue?style=for-the-badge" />
<img src="https://img.shields.io/badge/Release-R00F03SP00-blue?style=for-the-badge" />
<img src="https://img.shields.io/badge/Language-Go%201.23-green?style=for-the-badge" />
<img src="https://img.shields.io/badge/Type-Harness%20%7C%20SAST%20%7C%20AI-purple?style=for-the-badge" />
<img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=for-the-badge" />
<a href="https://github.com/lxcxjxhx/HOS-LS/actions/workflows/go-ci.yml"><img src="https://github.com/lxcxjxhx/HOS-LS/actions/workflows/go-ci.yml/badge.svg" alt="Go CI" /></a>
<a href="https://www.gnu.org/licenses/agpl-3.0"><img src="https://img.shields.io/badge/License-AGPLv3-blue.svg?style=for-the-badge" /></a>

</div>

> **R00F03SP00 / v0.3.0**：MCP 新增只读 `harness_result`，客户端可直接取得已校验的 completed
> 运行结果，无需重新扫描；v0.2.0 已提供 CLI `harness report` 从存储结果重出 JSON/SARIF/Markdown。
> v0.1.0 已交付统一工具注册表、审计恢复、只读运行列表/回放与 MCP 只读观察工具。旧 Python `0.3.16` 产品冻结在
> `legacy/python-0.3.x` 分支，历史 tag/release 保持不可变；它们不再是 `main` 的构建入口。
> 原目标、调研、架构与迁移记录见 [rewrite-plan.md](docs/rewrite-plan.md)、
> [rewrite-research.md](docs/rewrite-research.md)、[parity-matrix.md](docs/parity-matrix.md)
> 与 [ADR 0001](docs/adr/0001-go-runtime.md)；H4 产品化记录见
> [harness-productization-plan.md](docs/harness-productization-plan.md)。

HOS-LS 是单二进制 Go 工具：用确定性规则/外部 SAST 收集候选，用可回放的 Harness 工件记录运行，
并可选地让独立 AI verifier 按文件、行号、片段证据复核候选。AI 不是默认黑盒；真实 provider
必须显式启用。

## 快速开始

```bash
go build -o hos-ls ./cmd/hos-ls

# 确定性静态扫描（无需网络/模型）
./hos-ls scan --static-only --format json tests/fixtures/v1
./hos-ls scan --static-only --format markdown --output report.md tests/fixtures/v1

# 审计工作流（静态候选 + 可选独立 AI 验证）
./hos-ls audit --workflow unit-review --format json tests/fixtures/v1
./hos-ls audit --workflow unit-review --ai --config hos-ls.yaml --format json tests/fixtures/v1

# baseline 增量审计
./hos-ls audit --workflow unit-review --write-baseline baseline.json --format json <target>
./hos-ls audit --workflow diff-review --baseline baseline.json --format json <target>

# Harness 工件
./hos-ls scan --harness --harness-dir .hos-ls/runs --static-only tests/fixtures/v1
./hos-ls harness list --harness-dir .hos-ls/runs
./hos-ls harness inspect --harness-dir .hos-ls/runs <run-id>
./hos-ls harness replay --harness-dir .hos-ls/runs <run-id>
./hos-ls harness report --harness-dir .hos-ls/runs --format markdown <run-id>
./hos-ls harness resume --harness-dir .hos-ls/runs <run-id>

# 外部 SAST（由运行环境提供二进制；缺失明确记录为 not_run）
./hos-ls audit --sast semgrep,bandit --workflow unit-review --format json <target>

# MCP stdio 与声明式 Skill
./hos-ls mcp serve
./hos-ls skills list
```

Windows 上可构建为 `hos-ls.exe`；`scripts/build_go_binaries.py` 可交叉编译
Linux/macOS/Windows × amd64/arm64 并生成 `checksums.txt`。

## 当前能力

- **确定性扫描**：Go RE2 内置规则（SQL 注入、命令注入、XSS、硬编码凭证等），文件发现/忽略/
  大小限制/符号链接拒绝，JSON、SARIF 2.1.0、Markdown 报告。
- **依赖供应链 v1 子集**：`requirements.txt` 与 `package.json` 的 typosquat、弃用包、
  未锁定版本检查（启发式，finding 标记 `needs_validation`）。
- **外部 SAST 适配**：Semgrep（SARIF）、Bandit（JSON）、CodeQL（已有数据库的
  `database analyze`）；统一记录 `completed` / `not_run` / `tool_error`。
- **独立 AI verifier**：OpenAI 兼容 HTTP provider；严格 JSON schema、行号与源码片段校验；
  每次验证使用独立上下文；支持预算、失败降级、`confirmed` / `needs_validation` /
  `rejected` 状态与证据追加；coverage 记录 attempted/verified/failed/tokens。
- **Baseline / diff-review**：基于文件内容与 finding 指纹过滤未变化旧问题；当前
  `diff-review` 是 baseline 过滤，不解析 git unified diff。
- **Harness-first**：仅追加 `events.jsonl`、`manifest.json`、`result.json`、sha256 工件哈希；
  只读 `list`（逐运行校验，损坏运行标 `valid=false`）、`inspect`、`replay`，并可从已校验的
  存储结果重出 JSON/SARIF/Markdown 报告的 `report`；completed 幂等 `resume`、failed 重试、
  工具注册与 allowed roots 白名单。
  `harness tools` 导出 `security_scan` / `audit_review` 契约；审计运行记录 `use_ai`、`sast`
  参数，`harness resume` 按配置重建注册表，completed 审计恢复不调用 provider。
- **MCP stdio**：使用官方 Go SDK `github.com/modelcontextprotocol/go-sdk v1.3.1`，暴露
  `security_scan`、`audit_review` 与只读 `harness_inspect` / `harness_list` /
  `harness_replay` / `harness_result`；闭合参数 schema、路径白名单、stdout 仅协议 JSON。
- **Skill 包**：内置 `security-audit` 声明式 `SKILL.md` + `schema.json`；Skill 只作为受控
  文档/契约加载，不执行 skill 携带的脚本。

## 配置

Go v1 的配置是严格的 YAML：未知字段报错，API key 只从环境变量读取，不出现在 YAML 中。

```yaml
ai:
  provider: openai
  model: your-model
  base_url: https://api.example.com/v1
  max_tokens: 8192
  temperature: 0.0
  timeout_seconds: 180
audit:
  workflow: unit-review
  max_units: 200
  max_tokens: 0
  max_duration_seconds: 0
harness:
  dir: .hos-ls/runs
  allowed_roots:
    - .
report:
  format: json
```

- `HOS_LS_AI_API_KEY`：AI provider key（不写入配置/工件）。
- `HOS_LS_CONFIG_PATH`：配置文件路径；未指定时依次尝试显式 `--config`、环境变量、
  当前目录 `hos-ls.yaml`。
- `HOS_LS_HARNESS_ALLOWED_ROOTS`：覆盖 allowed roots（路径分隔符分隔）。
- 验证失败/工具缺失不会被写成“没有发现问题”：使用 `needs_validation`、`not_run`、
  `tool_error` 或 coverage 字段明示。

## 验证与证据

- [scripts/go_functional_smoke.py](scripts/go_functional_smoke.py)：真实构建二进制并执行
  CLI、静态扫描、报告、Harness、audit、mock AI、baseline、依赖扫描、Skill、MCP stdio
  黑盒检查，动态写入 `artifacts/go-functional-report.json`。支持 `--binary PATH` 直接测试
  已安装二进制，以及 `--real-ai-config PATH`（配合 `HOS_LS_AI_API_KEY`）追加真实 provider
  验证检查。
- [scripts/record_go_functional_demo.py](scripts/record_go_functional_demo.py)：从真实报告
  渲染 dashboard/poster 并录制 WebM 演示视频，不硬编码结果。
- [scripts/build_go_binaries.py](scripts/build_go_binaries.py)：跨平台候选构建与 checksums。
- [scripts/check_go_release.py](scripts/check_go_release.py)：版本/tag/README/Dockerfile/
  发布说明/CHANGELOG 一致性与边界表述守卫。
- 本次发布的验证边界与运行说明见 [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md)。

## 指标、成本与限制（如实说明）

- 历史 Python `0.3.16` 的小样本 50 对 RepoPairBench 记录（确认率 42%、patched 误报 28%、
  Pair-Correct 26%）与成本约 1/5 的单次账单记录，是 legacy 项目自测记录；**Go `0.3.0` 尚未
  做同口径复测，不代表、也不构成新的效果或成本承诺**。未补齐原始逐样本证据前不得作为销售承诺。
- v1 静态规则是有限规则集，不是全语言语义分析；外部 SAST 的真实二进制/数据库由运行环境
  提供，缺失时明确 `not_run`。
- AI 验证使用静态/SAST 候选作为输入，不等同于完整自主漏洞发现；AI provider、CodeQL
  数据库、动态 PoC/沙箱执行、RAG/7-Agent、远程硬件、旧 chat/TUI/panel 不在 v1 默认范围，
  历史能力保留在 [legacy/python-0.3.x](https://github.com/lxcxjxhx/HOS-LS/tree/legacy/python-0.3.x)。
- 默认只读源码；v1 不执行被扫描代码，不提供动态 exploit 生成；AI 与外部工具通过显式
  CLI 开关启用，运行工件写入忽略目录 `artifacts/` 或 `.hos-ls/runs/`。

## 发布与贡献

- 当前版本：`0.3.0`，Release code：`R00F03SP00`（[v0.3.0 发布说明](docs/releases/v0.3.0.md)；历史
  [v0.2.0](docs/releases/v0.2.0.md)、[v0.1.0](docs/releases/v0.1.0.md) 与 [v0.0.1](docs/releases/v0.0.1.md) 保持不变）。
- 流程见 [docs/release-policy.md](docs/release-policy.md)；提交使用 Conventional Commits + DCO
  `Signed-off-by`，每个节点独立 PR，通过 squash 合并并删除分支。
- 许可证：GNU Affero General Public License v3.0（见 [LICENSE](LICENSE)）。
