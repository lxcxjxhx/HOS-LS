# Changelog

本文件记录 HOS-LS 面向用户的版本变更，格式遵循 Keep a Changelog。版本号自 `0.3.11` 起使用
3 段 SemVer；Release 编号/tag 使用 `R00F00SP00`（见 `docs/release-policy.md`）。
历史 `v0.3.x` 四段标签保持不可变，较早记录见 GitHub Releases。

## [Unreleased]

## [0.3.0] - 2026-12-18

### Added

- MCP 新增只读 `harness_result` 工具：复用 `Runner.Result` 的 run id/manifest/事件/结果 hash 校验，直接返回 completed 运行的已验证 `ScanResult`，不重新执行扫描或调用 provider；MCP 工具总数 6。

### Changed

- MCP 只读工具面扩展为 `harness_inspect` / `harness_list` / `harness_replay` / `harness_result`；既有执行工具名称、参数与输出保持不变。
- 默认 `scan` / `audit` 入口、Harness 工件 schema 保持不变；无新增写操作、恢复/删除或任意命令执行面。

## [0.2.0] - 2026-12-18

### Added

- 新增只读 `harness report RUN_ID`：校验并读取已存储的 completed 运行结果，重新输出 JSON/SARIF/Markdown 报告（支持 `--format`、`--output`），不重新扫描、不调用 provider、不改写工件；失败或损坏运行返回显式错误。
- `Runner.Result` 统一复用运行校验流程，读取结果前校验 run id、manifest、事件序号/配对及事件/结果 hash。

### Changed

- scan/audit/harness report 共用报告格式判定与输出助手；向 stdout 写报告失败时现在显式返回错误与非零退出码，不再忽略。
- 默认 `scan` / `audit` 输出与行为保持不变，无新写工件/删除入口或可执行面。

## [0.1.0] - 2026-12-17

### Added

- Harness 内建工具注册表统一导出 `security_scan` / `audit_review`；`audit_review` 参数记录 `use_ai`、`sast`，失败审计运行可由 `harness resume` 按配置重建注册表后重试，completed 审计恢复直接读取存储结果、不调用 provider。
- 新增只读 `harness list` 与 `harness replay RUN_ID`：列表按创建时间倒序并校验每个运行，损坏运行显式标 `valid=false`、不阻断其他条目；回放校验事件序号与工件哈希，不修改工件。
- MCP 增加只读 `harness_list`、`harness_replay`（闭合 schema、只读注解），与 CLI 共用同一列表/回放校验逻辑；MCP 工具总数 3 → 5。

### Changed

- 默认 `scan` / `audit` 入口保持不变；Harness 审计事件新增 `use_ai`/`sast` 参数记录，旧审计工件仍可 inspect，恢复时缺失字段按 false/空处理。
- 构建与 smoke 脚本动态读取当前版本/Release code；演示 HTML 的 Release 标记来自真实 smoke 报告。

### Documentation

- 新增 H4 Harness 产品化计划；记录 H4a 工具注册表/审计恢复、H4b 运行列表/回放、H4c MCP 只读观察已交付，H4d 性能基准暂缓。

## [0.0.1] - 2026-12-16

### Added

- Go 1.23 Harness-first 重写（`R00F00SP01`）：单二进制 CLI、严格配置、领域契约与 JSON/SARIF/Markdown 报告。
- 确定性扫描：SQL 注入、命令注入、XSS、硬编码凭证内置规则；`requirements.txt`/`package.json` 依赖供应链检查（typosquat/弃用/未锁定）。
- Harness 运行：仅追加 `events.jsonl`、`manifest.json`、`result.json`、sha256、`inspect`、completed 幂等 `resume`、failed 重试与 allowed roots。
- 审计工作流：`unit-review`/`diff-review`，baseline 稳定指纹过滤，独立 AI verifier（严格 JSON/行号/片段校验、预算与 coverage），`audit --sast` 外部 SAST 适配（Semgrep/Bandit/CodeQL）。
- MCP stdio（官方 Go SDK v1.3.1）：`security_scan`、`audit_review`、只读 `harness_inspect`；内置声明式 `security-audit` Skill。
- 跨平台候选构建（6 目标 + checksums）、Go 功能 smoke 10/10、数据驱动演示视频脚本与 release 守卫脚本。

### Changed

- `main` 切换为 Go 产品；旧 Python `0.3.16` 冻结到 `legacy/python-0.3.x` 分支，历史 tag/release 不变。
- CI/Release 切换到 `go-ci.yml` 与 Go 版本的 `release.yml`；README/Dockerfile/docker-compose 更新为 Go 构建。

### Notes

- 历史 Python 50 对指标与成本记录是 legacy 自测记录；Go `0.0.1` 未做同口径复测，不代表/不构成新的效果或成本承诺。
- v1 不含旧 7-Agent、RAG/训练、动态 PoC/沙箱、远程硬件、chat/TUI/panel；这些能力保留在 legacy 分支。

## [0.3.16] - 2026-12-16

### Fixed

- 修复 Pure-AI 流水线 `_run_agent_4` / `_run_agent_5` 等确定性 Agent 方法被错误嵌套在
  `_safety_net_agent_3` 内部、导致运行时 `AttributeError` 的问题；现在这些方法属于
  `MultiAgentPipeline` 类，并由回归测试锁定。
- 移除演示页 `scripts/record_functional_demo.py` 中硬编码的终端摘要、边界说明和固定检查 ID 列表：
  标题状态、模块列表、终端输出、跳过项与视频逐项展开全部从本次 `functional-report.json` 动态渲染。

### Added

- `scripts/mock_llm_server.py`：本地 OpenAI 兼容 mock LLM，用于离线驱动真实 Pure-AI CLI /
  `PureAIAnalyzer` / OpenAI provider / Agent-0..3 + 确定性 Agent-4..6 的端到端测试。
- `scripts/functional_smoke.py` 新增 `pure_ai_mock` 检查：实际运行
  `scan --pure-ai --harness`，校验 4 次本地 LLM 调用、1 条 `ai_analysis` 发现与 Harness 结果。
- `tests/unit/ai/test_pure_ai_pipeline_wiring.py` 回归测试。
- 重新生成 `docs/testing/full-functional-test-report.md` 与演示视频（数据驱动，无硬编码结果）。

## [0.3.15] - 2026-12-16

### Added

- 新增 `scripts/functional_smoke.py`：真实执行 CLI、静态规则扫描、HTML 报告、Harness 运行/检查/续跑、
  MCP stdio 工具调用、依赖供应链检查与发布守卫，输出 JSON/Markdown 证据报告。
- 新增 `scripts/record_functional_demo.py`：把真实报告渲染为独立 HTML 台账并用 Playwright 录制
  WebM 演示视频；新增 `docs/testing/full-functional-test-report.md`。
- CI 增加 `Run full functional smoke` 步骤。

### Fixed

- 修复 `analyze_files.py` 从错误模块导入 `get_token_tracker` 导致正常扫描 ImportError。
- 补全 `ScanConfig` CLI 控制字段，修复 `--static-only`、`--skip-data-update`、`--output` 等参数崩溃或未生效；
  `--static-only` 现在关闭 library/web/AI 分析层。
- `SecurityScanner._rule_analyze()` 现在同时执行内置确定性规则（24 条），默认静态扫描可检出 SQL 注入、
  命令注入、XSS、硬编码凭证等 fixture 问题。
- 修复 `SQLInjectionRule` 因文件中存在一条安全参数化查询而跳过整个文件的漏报。
- 修复 `--output` 报告生成调用不存在的 `generate_report`/`set_config_value` 的问题，改用 `ReportGenerator`。

## [0.3.14] - 2026-12-16

### Added

- 扩充并统一供应链依赖目录（issue #70）：PyPI 179、npm 116、Maven 40 个常见包/坐标，
  作为 typosquat 基线；弃用包表同步补充并集中到 `dependency_models.py`。
- 相邻字符换位检测：`requests → reqeusts` 这类 Levenshtein 距离为 2 的典型抢注变体现在可报出。

### Changed

- `dependency_chain_analyzer.py` 改为复用 `dependency_models.py` 的共享目录，移除重复表定义。
- CI 的 analyzer 单测步骤覆盖 `dependency_models` 与 `dependency_catalog`。

## [0.3.13] - 2026-12-16

### Fixed

- 修复 `VersionRange` 对预发布版本排序错误：`1.0.0rc1` 不再被误判为满足 `>=1.0.0`；
  `dev < a < b < rc < final < post` 按 SemVer/PEP 440 风格比较。
- 无法识别的版本后缀不再被静默解析为数字，范围匹配返回 `False`。

### Added

- 为 `dependency_models` 补齐单元测试（issue #71）：边界/开闭区间、预发布与后发布、
  等价拼写与 build 元数据、Ecosystem 别名、DependencyReport 默认可变对象独立性。

## [0.3.12] - 2026-12-16

### Removed

- 删除从未运行的本地语义分析死代码：`SecurityScanner._semantic_analyze`、
  `self.local_analyzer`、缺失的 `src/ai/local_semantic_analyzer.py` 引用、孤儿模块
  `src/core/scanner_analyze.py`，以及 `src/plugins/builtin/semantic_analysis_plugin.py`。
- 分析配置中同步移除无效的 `semantic` 开关；扫描结果不再计算不存在的 semantic findings。

### Fixed

- 关闭 issue #69：不再让一个永远返回空列表的 `_semantic_analyze` 让“未扫描”看起来像
  “已扫描且无问题”；插件管理器不再因导入缺失的 semantic 插件而跳过后续内置插件注册。

## [0.3.11] - 2026-12-16

### Added

- 发布规范 `docs/release-policy.md`：主干开发、逐节点 PR/合并、质量门禁、回滚与热修复规则。
- `scripts/release.py`：3 段 SemVer 与 `R00F00SP00` 映射、发布元数据一致性检查、GitHub Release 标题。
- `.github/workflows/release.yml`：tag 触发的发布元数据校验、确定性测试与 GitHub Release 发布。
- `.github/PULL_REQUEST_TEMPLATE.md` 与 `CHANGELOG.md`。
- CI 增加 release metadata 校验与确定性 stdlib 套件执行步骤。

### Changed

- 包版本规范化：`0.3.10.0` → `0.3.11`；新发布 tag 采用 `R00F03SP11` 格式。
- CONTRIBUTING/README 指向统一发布规范；旧四段版本仅作历史保留。

## [0.3.10.0] - 2026-12-16

### Added

- MCP `tools/list` 增加只读 `harness_inspect(run_id)` 工具；`tools/call` 支持只读运行快照。

### Changed

- MCP 多工具契约文档与测试更新；白名单仅作用于 `security_scan`。

## [0.3.9.1] - 2026-12-16

### Added

- `scripts/check_product_claims.py` 与 CI 步骤：校验小样本指标算术、成本边界与禁用表述。

## [0.3.9.0] - 2026-12-16

### Added

- `HOS_LS_HARNESS_ALLOWED_ROOTS` 目标根目录白名单（解析后包含检查）。
- `ToolRegistry` 对闭合 schema 拒绝意外参数。

## [0.3.8.0] - 2026-12-16

### Added

- 最小 MCP stdio 服务：`initialize` / `ping` / `tools/list` / `tools/call`（`security_scan`）。
- 扫描执行期间重定向 stdout 保护协议流。

## [0.3.7.0] - 2026-12-16

### Added

- `builtin_tool_specs()`、`inspect_run()` 与 `hos-ls harness tools/inspect` 只读 JSON 接口。

## [0.3.6.0] - 2026-12-16

### Added

- `replay_run()`、`HarnessRunner.resume_scan()` 与 CLI `--harness-resume`。
- 完成态只读幂等恢复、失败/中断 attempt 重试、悬空结果收尾和哈希/事件序号校验。

## [0.3.5.0] - 2026-12-16

### Added

- `--harness` 可选模式、`ToolRegistry`/`ToolSpec`、`security_scan` 工具。
- 仅追加 `events.jsonl`、`manifest.json`/`result.json` 运行工件与 `HarnessRunner`。
- 产品化方案 N1 与 README 指标/成本口径纠偏（PR #73）。
