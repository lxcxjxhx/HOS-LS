# R00F00SP01 调研：原 HOS-LS 目标/实现与高星开源 Skill/项目

> 调研日期：2026-12-16。开源项目星数为检索时点快照，会继续变化；采用前需核对各项目许可证与当前维护状态。

## 1. 原 HOS-LS 的完整目标

### 1.1 产品定位与目标客户
依据 `README.md`、`docs/productization-plan.md` 与 `docs/harness-mode.md`：

- 面向正在使用 AI 写代码、但被 SAST 告警噪声与 LLM 成本拖住的 20–200 人研发/安全团队，以及 1–5 人安全/平台团队；
- 主要场景是代码在 Git/CI 中、主力语言 Python/JS/TS/Java，希望先让静态规则和 CodeQL 定案，再把 AI 用于语义盲区；
- 核心卖点是「静态规则 → CodeQL/SAST → AI 验证」级联、确定性证据链（文件/行号/代码片段/状态）与如实标注的小样本指标。

### 1.2 原有能力与指标口径
- 扫描能力：Click CLI（`scan`、`chat`、`panel`、`serial`、`index`、`rules`、`config`、`init`、`model`、`nvd` 等）、静态/规则/AST/CST/依赖链分析、AI 验证、报告生成、可选 Harness 工件与 MCP stdio。
- Pure-AI：7-Agent 多智能体流水线（Context/理解/风险/验证/攻击链/对抗/裁决等），并有 RAG、证据链、行号校验、信号追踪、结果转换、缓存/断点续传等辅助模块。
- 级联：`sast_prefilter.enabled` 默认 false；CodeQL/Semgrep/Bandit 缺失时按代码降级并记录，不把“未运行”说成“未发现”。
- 既有指标：小样本 50 对 RepoPairBench 子集，确认率 42%（21/50）、高危识别 54%（27/50）、patched 误报 28%（14/50）、Pair-Correct 26%（13/50）；10 样本受控对比与 9 对仓库观察均为小样本观察。
- 成本：约 1/5 指 2026-08-16 某次项目账单记录（按标价预估 ¥25.4 / 实际 ¥5.02），不是长期折扣承诺；50 对逐样本 ID、原始结果与账单尚未归档。
- 发布：`R00F00SP00` 规则（R=MAJOR、F=MINOR、SP=PATCH），Conventional Commits、DCO、每个节点独立 PR、squash 合并、历史 tag 不可变；当前 legacy 版本 `0.3.16 / R00F03SP16`。

### 1.3 原仓库实现盘点
- `src/` 348 个 Python 文件，约 114,124 行；`tests/` 98 个文件，约 16,831 行。
- 主要目录（Python 文件数）：`ai` 80、`analyzers` 49、`core` 36、`integration` 26、`rules` 24、`nvd` 21、`ecatsl` 19、`plugins` 17、`cli` 17、`utils` 15、`reporting` 5、`harness` 4、`execution` 3、`analysis` 1 等。
- 最近的工程事实：全量 pytest 记录为 549 tests / 521 passed / 28 skipped / 0 failed；已修复若干缺失模块/死代码/版本比较/供应链目录问题；Harness（H1–H3c）是在旧扫描器外的可选包装层；当前环境未安装 Go/Rust 工具链。
- 研究线：`docs/research-plan-v2-dcav.md`（可归因、可证伪漏洞验证）、`docs/p0-kill-experiment-plan.md`、`docs/ecatsl-run-report.md` 属于研究/评估计划，不应直接当作 v1 产品需求。

### 1.4 结论
旧实现有真实可复用的契约（Harness 工件/恢复、MCP 安全调用、finding 证据链、级联与指标纪律），但产品核心被多套实验模块、重复框架与未接线路径拖重。重写应保留已验证的契约与产品纪律，而不是逐文件翻译 Python。

## 2. 高星开源 Skill 与项目调研

### 2.1 Skill 与 Agent 约定
| 项目 | 快照星数 | 观察 | 采用决策 |
| --- | ---: | --- | --- |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | 约 88.1k（GitHub API 2026-12-16） | MIT；coding-agent 安全审计 skill：unit review、diff review、六阶段隔离 agent 工作流、独立复核、findings JSON/SARIF、baseline、覆盖台账、预算/容器边界；README 说明它演化出 Cloudflare vulnerability discovery harness | **主要设计参考**：借鉴工作流分层、finding 合同、独立验证、基线与预算器；不照搬其 Node 脚本 |
| [anthropics/skills](https://github.com/anthropics/skills) | 约 208.6k（GitHub API） | Agent Skills 官方公开示例仓库，包含 `mcp-builder`、`skill-creator`、`webapp-testing` 等；定义 `SKILL.md`+资源目录的组织方式 | 参考 Skill 包装、工具契约与测试方式；v1 只加载受控磁盘/内置 skill，不执行 skill 自带的任意脚本 |
| [ComposioHQ/awesome-claude-skills](https://github.com/ComposioHQ/awesome-claude-skills) | 约 81.7k（检索快照） | 技能目录/索引 | 仅作发现目录参考，不作为运行时依赖 |

### 2.2 Go MCP / Agent / Provider 生态
| 项目 | 快照星数 | 观察 | 采用决策 |
| --- | ---: | --- | --- |
| [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk) | 约 5.5k（GitHub API） | 官方 Go MCP SDK，与 Google 协作维护；提供 server/client 与工具协议 | **MCP 首选依赖**，锁版本 |
| [mark3labs/mcp-go](https://github.com/mark3labs/mcp-go) | 约 9.3k（GitHub API） | 社区 Go MCP 实现，MIT | 作为备选对照；不做双轨实现 |
| [cloudwego/eino](https://github.com/cloudwego/eino) | 约 13.9k（GitHub API） | Go LLM/AI 应用开发框架 | 只作架构参考；v1 不引入通用 agent 框架，保持 harness 状态机可控 |
| [google/adk-go](https://github.com/google/adk-go) | 约 9.1k（检索快照） | Go agent 工具包（构建/评估/部署） | 参考 agent/tool 设计，不依赖 |
| [openai/openai-go](https://github.com/openai/openai-go) | 约 3.6k（检索快照） | OpenAI 官方 Go SDK | OpenAI 兼容 provider 候选；若标准库 HTTP 足够则保持零 SDK 依赖，P3 ADR 定 |
| [spf13/cobra](https://github.com/spf13/cobra) | 约 45.0k（检索快照） | Go CLI 框架 | CLI 候选；子命令保持很少时优先标准库 `flag`，P1 决定 |
| [goreleaser/goreleaser](https://github.com/goreleaser/goreleaser) | 约 16.2k（检索快照） | Go 发布工程工具 | P5 可选的跨平台构建/checksums 方案，先复用 GitHub Actions |

### 2.3 安全扫描与外部 SAST 参考
| 项目 | 快照星数 | 观察 | 采用决策 |
| --- | ---: | --- | --- |
| [securego/gosec](https://github.com/securego/gosec) | 约 9.0k（检索快照） | Go 安全检查器；规则/报告/工具组织 | 参考 Go 安全工具设计，不作为 HOS-LS 对其他语言的扫描依赖 |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 约 40.2k（检索快照） | Go 安全扫描/依赖/配置/秘密检测 | 参考供应链和报告结构；按需作为外部工具适配对象 |
| [semgrep/semgrep](https://github.com/semgrep/semgrep) | 约 18.3k（检索快照） | 多语言模式 SAST | 外部工具适配器来源；不在 Go 核心重写其引擎 |
| [github/codeql](https://github.com/github/codeql) | 约 10.5k（检索快照） | CodeQL 库/查询与扫描 | 作为级联深扫外部工具与 SARIF 来源 |

### 2.4 从调研提炼的产品规则
1. **Harness-first**：运行、工具、验证、证据、预算、基线是一等对象；AI 不是黑盒 `scan_sync` 的替代品。
2. **独立验证**：finding 必须经过不同上下文/独立 verifier（或明确 `needs_validation`），不能同 agent 自证 CONFIRMED。
3. **Finding 合同**：状态、位置、证据、攻击路径/影响、修复建议、置信度与覆盖台账均结构化；缺失外部工具显示 `not_run`。
4. **Diff/Baseline**：diff review 只报告变化引入的问题，稳定指纹避免重复报告；默认先出 finding 供人工/后续复现确认。
5. **预算与边界**：AI 调用前确认预算；源码只读、输出目录可写、密钥脱敏；不执行不可信代码/skill 脚本。
6. **Skill 可替换但受控**：内置审计 skill 使用标准 Markdown + schema；每个 skill 声明工具权限、输入输出和停止条件。

## 3. 主要来源

- 仓库内文档：`README.md`、`PROJECT_STRUCTURE.md`、`docs/productization-plan.md`、`docs/harness-mode.md`、`docs/release-policy.md`、`docs/research-plan-v2-dcav.md`。
- 原仓库统计：`src/` 与 `tests/` 文件/行数统计（2026-12-16）；最近全量 pytest 记录与 `R00F03SP16` release。
- 开源项目页：上表链接；星数为 GitHub API 或检索快照；具体能力描述以各项目 README 为准。
