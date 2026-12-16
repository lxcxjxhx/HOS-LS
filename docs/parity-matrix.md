# R00F00SP01 v1 Parity Matrix

> 状态：`keep` = Go v1 交付；`defer` = 记录但不进入 v1；`drop` = 不移植。  
> 原则：旧功能不是默认兼容承诺；每个 `keep` 行必须有自动化测试或黑盒验收场景。

| 能力 | 旧实现位置（legacy） | v1 决策 | 验收/说明 |
| --- | --- | --- | --- |
| `scan` CLI 与参数 | `src/cli/commands/scan_cmd.py` | keep | `scan --static-only`、退出码、JSON/SARIF/Markdown 输出；未知参数报错 |
| 严格配置加载 | `src/core/config.py` | keep | YAML/环境变量；未知键明确报错；密钥不入工件 |
| 文件发现与忽略 | `src/core/analyze_files.py`、`src/utils/file_discovery.py` | keep | 忽略规则、最大文件/超时、符号链接/越界测试 |
| 内置 SQL/命令/XSS/硬编码凭证规则 | `src/rules/builtin/` | keep | fixture 正反例；正则仅用 Go RE2 兼容能力，不能静默丢弃不兼容规则 |
| 外部 Semgrep/Bandit/CodeQL 适配 | `src/analyzers/sast_prefilter.py` 等 | keep（外部工具） | fake runner 单测；缺失 `not_run`、超时/错误状态明确 |
| 依赖供应链检查 | `src/analyzers/dependency_*` | keep（v1 子集） | requirements.txt/package.json 解析；typosquat/弃用/版本范围正反例 |
| AI 验证 provider | `src/ai/pure_ai_analyzer.py` | keep（简化） | OpenAI 兼容 HTTP + 本地 `httptest` mock；严格 JSON/行号/片段校验；真实 provider opt-in |
| 独立 verifier | 旧 Agent 对抗/裁决路径 | keep（新契约） | 新上下文独立复核；禁止发现者自证 CONFIRMED；超时/预算拒绝记录 |
| Harness 事件与工件 | `src/harness/*` | keep（重设计核心） | `events.jsonl`、`manifest.json`、`result.json`、sha256、replay/inspect；v1 schema 不兼容旧工件 |
| Harness resume | `src/harness/core.py` | keep | completed 幂等；failed 重试；损坏/缺失结果拒绝；不重复扫描 |
| MCP stdio | `src/harness/mcp_server.py` | keep | 官方 Go SDK；`initialize`/`ping`/`tools/list`/`tools/call`；工具注册白名单与闭合 schema |
| MCP 只读 inspect | `src/harness/mcp_server.py` | keep | 只读、不写事件、非法 run_id/缺失/损坏工件返回明确工具错误 |
| Skill 包 | 旧 Python `prompts/` | keep（新格式） | 内置 `SKILL.md` 风格流程 + JSON schema；只读加载受控路径；不执行 skill 脚本 |
| Baseline / diff review | 旧 diff/增量路径 | keep（新契约） | 文件内容 ID + finding 指纹；不重复报告未变化旧问题；diff-review 工作流有黑盒测试 |
| 报告与证据链 | `src/reporting/` | keep | JSON/SARIF/Markdown；证据字段、严重度、状态、schema_version 校验 |
| 纯 AI 7-Agent 流水线 | `src/ai/pure_ai/` | defer | 不原样移植；以显式工作流 + 独立验证替代；如未来基准证明多 Agent 净收益再 opt-in |
| RAG/向量库/Neo4j/embedding | `src/ai/pure_ai/rag/`、`src/rag_knowledge_base/` | drop/defer | 不进入 v1；先证明真实产品收益 |
| 本地训练/prompt evolution | `src/ai/pure_ai/` 相关模块 | drop/defer | 不进入 v1 |
| chat/TUI/panel | `src/cli/main.py` 等 | drop/defer | v1 以 CLI/JSON/Harness 为主 |
| 远程 SSH/串口/蓝牙 | `src/integration/remote_scan/` | defer | 无硬件测试目标，不宣称支持 |
| 动态 PoC/沙箱执行 | `src/execution/`、`src/analyzers/verification/` | drop/defer | v1 默认不执行目标代码；后续如加入必须独立安全评审与审批 |
| ecatsl / DCAV 研究线 | `src/ecatsl/`、研发文档 | defer | 保持研究计划身份，不混入 v1 产品核心 |
| 旧 Python 插件体系 | `src/plugins/` | drop | v1 用工具注册表/Skill 包替代，不保留双插件体系 |

## P5b 验收记录（2026-12-16）

- `keep` 已实现并通过自动化/黑盒证据：
  - `scan`/严格配置/文件发现/内置规则/JSON/SARIF/Markdown：`internal/scanner`、`internal/config`、`internal/rules`、`internal/report` 测试 + `scripts/go_functional_smoke.py`。
  - 外部 SAST adapter：`internal/sast` SARIF/Bandit JSON 解析、`not_run`/`tool_error` 测试；`audit --sast` 并入工作流，fake adapter 合并与缺失工具测试（`internal/audit/sast_integration_test.go`）；真实工具缺失时不伪装为空结果。
  - 依赖供应链 v1 子集：`internal/deps` + `scanner.Scan` 集成 `requirements.txt`/`package.json` typosquat、弃用、未锁定版本；忽略 `node_modules` 等目录；正反例测试与 smoke 的 `dependency_scan` 检查（10/10）。
  - AI provider/独立 verifier/baseline/diff-review/unit-review：`internal/provider`、`internal/audit` 测试与 CLI mock provider 测试；`audit --ai` 证据/行号/片段/预算/失败降级。
  - Harness 事件/工件/哈希/inspect/resume/tools：`internal/harness` 测试 + CLI 黑盒。
  - MCP stdio 与 Skill 包：`internal/mcp` in-memory + 真实二进制 stdio smoke；`internal/skills` 解析与加载边界测试。
- P5c 数据驱动演示视频：已新增 `scripts/record_go_functional_demo.py`，从 `artifacts/go-functional-report.json` 动态生成 dashboard/poster/WebM（不硬编码检查结果）；本轮 smoke 10/10 通过并成功录制视频（本地 artifact）。
- P6 切流完成：`legacy/python-0.3.x` 已推送到 Python `0.3.16` 基线（`86fd72e9`）；`main` 已移除旧 Python 产品代码/测试/旧配置/旧发布脚本，切换到 Go README/Dockerfile/docker-compose、`go-ci.yml`、`release.yml` 与 `scripts/check_go_release.py`；`R00F00SP01` annotated tag 与 GitHub Release `v0.0.1` 已发布，资产包含 6 平台二进制、checksums、演示 WebM 与 poster；发布资产命名修复后 checksums 与资产一致。`defer/drop` 项仍保持 deferred/drop，不进入 v1 默认能力。

## v1 发布前放行条件
- 所有 `keep` 行有可运行测试，且 PR 检查通过；
- `defer/drop` 行不出现在 v1 默认 CLI 帮助中，不造成“已支持”误解；
- 功能 smoke 覆盖 CLI、静态规则、外部工具 mock、AI mock、Harness、MCP、依赖检查；
- 旧 Python 版本与 release tag 不改写；旧 Harness 工件/配置不承诺互读，legacy 分支可保留读取能力。
