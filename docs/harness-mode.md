# HOS-LS Harness 模式（可选架构，H1–H2b）

> 更新：2026-12-16。状态：H1（可选模式/工具契约/事件日志）、H2（事件回放/安全恢复）与
> H2b（只读工具清单/运行检查接口）已实现。默认 `hos-ls scan` 路径不变，`--harness` 才进入本模式。

## 1. 为什么加 Harness 模式

HOS-LS 原有扫描入口是一条完整的 `scan_sync(target)` 调用，适合人工运行；当它要被
AI coding agent、CI 编排器或外部 Harness 调用时，还缺少三样东西：

1. **明确的工具契约**：调用方需要知道有哪些工具、参数是什么，而不是只能读 CLI 文本；
2. **可审计的执行记录**：每次运行要有稳定 run id、顺序事件、结果工件，失败也要留痕；
3. **渐进式架构升级**：新模式必须是可选项，不能破坏已在使用的 `scan` 与 `--pure-ai`。

HOS-LS Harness 模式只补这三样，把现有 `SecurityScanner` 包成一个带工具注册、事件日志和
运行工件的驱动器；H2 再补事件回放与安全恢复。**不重写扫描器，不改变任何检测逻辑**。

## 2. 使用方式

```bash
# 原有模式（默认，行为不变）
hos-ls scan . --pure-ai

# 可选 Harness 模式：仍复用同一个扫描器与配置
hos-ls scan . --pure-ai --harness

# 指定工件根目录
hos-ls scan . --pure-ai --harness --harness-dir .hos-ls/harness

# 恢复指定运行（RUN_ID 来自输出或 manifest；目标路径以运行记录为准）
hos-ls scan . --pure-ai --harness --harness-resume <run_id>

# 只读接口（输出纯 JSON，不启动扫描）
hos-ls harness tools
hos-ls harness inspect <run_id> [--harness-dir .hos-ls/harness]
```

`--harness` 与原有 `-c`、`--pure-ai`、`--output` 等参数兼容；未加 `--harness` 时不创建
Harness 工件，仍走原代码路径。`--harness-resume` 必须与 `--harness` 同时使用。
`--output` 仍按原逻辑生成报告。

### H2b：只读外部接口

- `hos-ls harness tools` 输出工具契约 JSON（`schema_version` + `tools` 列表，含每个工具的
  `name` / `description` / `input_schema`），当前即 `security_scan`。
- `hos-ls harness inspect RUN_ID` 输出只读运行快照（`run_id` / `status` / `target` / `tools` /
  `events_count` / `attempt` / `summary` / `error` / `manifest` 等），不写事件、不跑扫描。
- 对应 Python API：`builtin_tool_specs()`、`inspect_run(artifact_dir)` 与
  `HarnessRunner.inspect(run_id)`；缺失运行抛 `FileNotFoundError`，非法 `run_id` 抛 `ValueError`，
  损坏事件/工件抛 `HarnessArtifactError`。
- 这两个入口只做发现与查看，不提供执行任意工具的能力；执行仍走 `scan --harness` 的受控路径。

## 3. 单次运行产出

默认工件根目录：`.hos-ls/harness/`（已加入 `.gitignore`）。每次运行创建独立目录：

```text
.hos-ls/harness/<run_id>/
├── manifest.json   # 运行身份、状态、工具、摘要、事件/结果文件 sha256
├── events.jsonl    # 仅追加事件：seq / type / at / data
└── result.json     # 复用 ScanResult.to_dict() 的扫描结果
```

事件顺序（正常路径）：

```text
run.started -> tool.call(security_scan) -> tool.result -> run.completed
```

失败路径同样落盘：`tool.error`、`run.failed`，manifest 写 `status=failed` 与错误类型/消息，
异常继续向上抛出，不会把失败伪装成“扫描完成”。配置对象（含 API key）不写入工件，
manifest 只记录 run id、目标路径、工具名和扫描摘要等最小信息。

### H2：事件回放与安全恢复

- `replay_run(artifact_dir)` 只读 `events.jsonl` 重建状态；检查事件序号从 1 连续递增、
  首个事件为 `run.started`、`tool.result`/`tool.error` 必须匹配最近的 `tool.call`。
  状态为 `completed`、`failed`、`interrupted` 或 `result_pending_completion`。
- `HarnessRunner.resume_scan(run_id, ...)`：
  - **completed**：校验 manifest 中事件/结果文件 sha256，直接返回 `result.json` 的只读结果
    （`StoredScanResult`），不重写任何工件、不调用扫描器；
  - **failed / interrupted**：追加 `run.resumed` 与新的 `tool.call(attempt=原+1)`，只重试
    未完成的工具调用，不新建 run 目录；成功或失败都继续追加事件；
  - **result_pending_completion**（结果已落盘、最终事件前中断）：从 `result.json` 直接补
    `run.resumed -> run.completed`，不重新扫描；
  - manifest 丢失但事件完整时，从事件与现存结果重建 manifest；序号断裂、结果文件损坏或
    sha256 不匹配抛 `HarnessArtifactError`，不把损坏结果当成功返回。
- 恢复重试的语义是“重跑该工具调用”；当前 `security_scan` 本身每次会重新扫描，不是增量
  缓存。扫描器内部的续传仍由原有 `--resume` 机制负责，两者不要混淆。

当前内置工具只有一个：`security_scan(target)`，直接调用现有 `scanner.scan_sync`。工具注册表
会校验必填参数、拒绝未知工具和重复注册。分层工具（静态/报告独立工具）留下一个节点按真实
需求拆，不为了看起来像多 Agent 而造空工具。

## 4. 编程入口

```python
from src.harness import HarnessRunner, builtin_tool_specs, replay_run
from src.core.config import ConfigManager

config = ConfigManager.load()
runner = HarnessRunner()
run = runner.run_scan(".", config)
print(run.run_id, run.artifact_dir, run.manifest["summary"])

state = replay_run(run.artifact_dir)                  # 纯回放，不执行扫描
info = runner.inspect(run.run_id)                     # 只读 JSON 视图（含 manifest）
specs = builtin_tool_specs()                          # 工具契约
resumed = runner.resume_scan(run.run_id, config)      # 完成态幂等；失败/中断态安全重试
```

注入自定义 scanner（`scan_sync(target)` 接口）可脱离模型/API 做测试；见
`tests/unit/harness/test_harness_mode.py` 与 `tests/unit/harness/test_harness_resume.py`。

## 5. 与 DeepSeek Harness 的产品模式对照

对照依据是当前安装的 DeepSeek Harness 文档（入口 profile、事件溯源 Session、工具 schema
与程序化 `ctx.agents` API）；这里描述的是设计借鉴，不是功能等价声明。

| 能力维度 | DSH 的产品化做法 | HOS-LS H1–H2 实现 | 当前不做 / 后续节点 |
| --- | --- | --- | --- |
| 入口模式 | 默认、headless、SDK、ACP 等多 profile | `scan` 默认模式保留；`--harness` / `--harness-resume`；只读 `harness tools` / `inspect` | 后续评估独立 headless/SDK/JSON-RPC 入口 |
| 工具契约 | 工具注册 + JSON 输入 schema + 执行日志 | `ToolRegistry` + `ToolSpec`；`builtin_tool_specs()` / `harness tools` 导出契约 | 当前仅 1 个内置工具，无外部工具注册协议 |
| 会话记录 | 仅追加、事件溯源，可派生/回放/恢复 | `events.jsonl` 仅追加、带递增 seq；`replay_run` 可回放；`resume_scan` 安全恢复；`inspect` 只读查看 | 暂不支持 fork/compaction |
| 产物管理 | 会话持久化、投影、查询 | 每 run 独立目录 + manifest 摘要 + sha256 校验/恢复前校验；只读 JSON 检查 | 暂无保留期/清理策略与 SQLite 查询 |
| 编程入口 | `ctx.agents.create()/resume()` | `run_scan()`、`resume_scan()`、`replay_run()`、`inspect_run()` | 暂无 JSON-RPC/SDK server |
| 扩展机制 | 插件组合包与 hooks | 工具注册类与可注入 scanner | H3 再评估插件/策略钩子，不先造空扩展点 |
| 权限边界 | 工具执行前的批准/沙箱策略 | 只运行本地扫描器，不新增任意命令执行能力 | H3 若接入外部工具再补策略与人工确认 |

## 6. 后续节点（单独 PR）

- **H2（已完成）**：`replay_run`、`resume_scan`、CLI `--harness-resume`；覆盖完成态幂等、
  失败/中断重试、`result_pending_completion` 收尾、哈希篡改拒绝与事件序号校验。
- **H2b（已完成）**：只读机器接口 `harness tools` / `harness inspect` 与
  `builtin_tool_specs()` / `inspect_run()`；不执行工具、不修改工件。
- **H3（分层工具与外部接入）**：按扫描阶段拆出静态/报告等独立工具，并保持每个工具的幂等键
  与失败隔离；评估 MCP/SDK 工具包装与执行策略、人工确认边界；先验证真实使用场景再扩大工具数。
- **H4（发布与评测）**：为 Harness 模式补独立评测与版本说明；无样本与账单证据前，不新增
  效率/准确率承诺。
