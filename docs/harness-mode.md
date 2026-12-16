# HOS-LS Harness 模式（可选架构，H1–H3c）

> **v1 重写说明（R00F00SP01）**：本文记录的是 legacy Python `0.3.x` 的可选 Harness 实现事实；
> Go v1 将以 Harness-first 重写核心，设计、范围与迁移见
> [rewrite-plan.md](rewrite-plan.md)、[parity-matrix.md](parity-matrix.md) 与
> [rewrite-research.md](rewrite-research.md)。旧 H1–H3c 工件/API 是参考基线，不承诺跨版本互读。
>
> 更新：2026-12-16。状态：H1（可选模式/工具契约/事件日志）、H2（事件回放/安全恢复）、
> H2b（只读工具清单/运行检查接口）、H3a（最小 MCP stdio 工具入口）、H3b（目标白名单/
> 闭合参数校验）与 H3c（MCP 只读 `harness_inspect` 工具）已实现。
> 默认 `hos-ls scan` 路径不变，`--harness` 才进入本模式。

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

### H3a：最小 MCP stdio 工具入口

从仓库根目录启动（newline-delimited JSON-RPC 2.0，stdin/stdout）：

```bash
python -m src.harness.mcp_server
```

外部 MCP 客户端可把进程配置为 `command: python`、`args: ["-m", "src.harness.mcp_server"]`，
并用 `HOS_LS_HARNESS_DIR` 指定工件目录（默认 `.hos-ls/harness`）。支持的最小方法集：

| 方法 | 行为 |
| --- | --- |
| `initialize` | 返回 `protocolVersion`、`capabilities.tools`、`serverInfo`（名称 `hos-ls-harness`） |
| `ping` | 返回空结果 |
| `tools/list` | 返回 `security_scan`（来自 `builtin_tool_specs()`）与只读 `harness_inspect` 的 `inputSchema` |
| `tools/call` | `security_scan` 接受 `arguments={"target": "<非空路径>"}`；`harness_inspect` 接受 `arguments={"run_id": "<简单名>"}`；额外参数直接拒绝 |

边界（按实际实现）：

- 工具执行通过 `HarnessRunner.run_scan` 走与 `scan --harness` 相同的路径，生成同一套
  `manifest/events/result` 工件；`HOS_LS_HARNESS_DIR` 可覆盖工件根目录，配置读取沿用
  `ConfigManager.load()`（`hos-ls.yaml`）。
- 只支持单连接、顺序处理；扫描执行期间会把 Python 标准输出重定向到 stderr，避免扫描器
  打印污染协议流。工具异常返回 `result.isError=true` 的文本内容，不伪装成正常完成。
- 不支持通过 MCP 恢复/删除/任意工具调用；目标白名单见 H3b，但仍没有 OS 级沙箱或人工审批：
  进程以当前用户权限读取 `target`，接入不可信调用方前需要外层隔离。
- 协议模块本身不依赖 MCP SDK，测试通过注入 handler 覆盖协议层；真实扫描的依赖/密钥校验
  由既有扫描器负责。

### H3b：目标白名单与闭合参数校验

- 设置环境变量 `HOS_LS_HARNESS_ALLOWED_ROOTS`（`os.pathsep` 分隔，Windows 为 `;`、POSIX 为
  `:`）后，MCP `tools/call` 会先对 `target` 做 `expanduser().resolve()`，再要求它位于任一
  许可根目录内；越界路径（含 `..` 穿越）在调用扫描器前返回 `isError=true` 的
  `PermissionError`，不会触发扫描。未设置或为空时保持既有 CLI 边界，不额外限制。
- MCP 传给扫描 handler 的是已解析的绝对路径，避免同一目标出现两种解释。
- `ToolRegistry.execute()` 在工具 schema 声明 `additionalProperties: false` 时拒绝意外参数；
  与 MCP 入口的参数校验形成同一约束（未知工具、缺参、多参均拒绝）。
- 仍然没有人工审批流程或 OS 级进程隔离；白名单是调用前的前置约束，不替代沙箱。
- 白名单只作用于 `security_scan` 的 target，不限制只读 `harness_inspect`。

### H3c：MCP 只读 `harness_inspect` 工具

- MCP `tools/list` 现在返回两个工具契约：`security_scan` 与 `harness_inspect`；后者 schema 为
  `{"run_id": string}`、`additionalProperties: false`。
- `harness_inspect` 通过 `HarnessRunner(artifact_root).inspect(run_id)` 读取
  `HOS_LS_HARNESS_DIR` 下的既有运行，返回 `inspect_run()` 的 JSON 内容（状态/摘要/manifest），
  不执行扫描、不写事件或工件，也不提供 recovery/delete。
- `run_id` 必须是简单目录名（`../` 等直接按 JSON-RPC `-32602` 拒绝）；运行缺失或
  manifest/事件损坏时按工具错误 `isError=true` 返回，不伪装为成功。
- `harness_inspect` 是只读工具，不走目标白名单；`security_scan` 的白名单与参数闭合约束不变。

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

| 能力维度 | DSH 的产品化做法 | HOS-LS H1–H3c 实现 | 当前不做 / 后续节点 |
| --- | --- | --- | --- |
| 入口模式 | 默认、headless、SDK、ACP 等多 profile | `scan` 默认模式保留；`--harness` / `--harness-resume`；`harness tools/inspect`；最小 MCP stdio `python -m src.harness.mcp_server` | 独立 headless/SDK profile 仍按需求评估 |
| 工具契约 | 工具注册 + JSON 输入 schema + 执行日志 | `ToolRegistry` + `ToolSpec`；`builtin_tool_specs()` / `harness tools` / MCP `tools/list` 导出；MCP 含 `security_scan` + 只读 `harness_inspect` | 当前 2 个 MCP 工具，无第三方工具注册协议 |
| 会话记录 | 仅追加、事件溯源，可派生/回放/恢复 | `events.jsonl` 仅追加、带递增 seq；`replay_run` 可回放；`resume_scan` 安全恢复；`inspect` 只读查看 | 暂不支持 fork/compaction |
| 产物管理 | 会话持久化、投影、查询 | 每 run 独立目录 + manifest 摘要 + sha256 校验/恢复前校验；只读 JSON 检查 | 暂无保留期/清理策略与 SQLite 查询 |
| 编程入口 | `ctx.agents.create()/resume()` | `run_scan()`、`resume_scan()`、`replay_run()`、`inspect_run()`；MCP `tools/call` 暴露 `security_scan` 与只读 `harness_inspect` | 无 SDK/ACP/完整 MCP 能力集 |
| 扩展机制 | 插件组合包与 hooks | 工具注册类与可注入 scanner | H3d 再评估分层工具与策略钩子，不先造空扩展点 |
| 权限边界 | 工具执行前的批准/沙箱策略 | `security_scan` 仅本地扫描器、可选 `HOS_LS_HARNESS_ALLOWED_ROOTS` 白名单与闭合 schema；`harness_inspect` 只读且限制 run_id 简单名 | H3d 若接入更多可执行工具/不可信调用方再补审批、OS 隔离与更细策略 |

## 6. 后续节点（单独 PR）

- **H2（已完成）**：`replay_run`、`resume_scan`、CLI `--harness-resume`；覆盖完成态幂等、
  失败/中断重试、`result_pending_completion` 收尾、哈希篡改拒绝与事件序号校验。
- **H2b（已完成）**：只读机器接口 `harness tools` / `harness inspect` 与
  `builtin_tool_specs()` / `inspect_run()`；不执行工具、不修改工件。
- **H3a（已完成）**：最小 MCP stdio 入口，暴露 `security_scan` 工具契约与调用；不支持恢复、
  任意工具或沙箱，详见上节边界。
- **H3b（已完成）**：`HOS_LS_HARNESS_ALLOWED_ROOTS` 目标根目录白名单（解析后包含检查）、
  `ToolRegistry` 闭合 schema 拒绝意外参数，MCP 越界调用在 handler 前拒绝。
- **H3c（已完成）**：MCP 增加只读 `harness_inspect(run_id)`，与 `security_scan` 形成多工具
  契约；只读、不回写工件、不提供 recovery/delete，run_id 限制为简单目录名。
- **H3d（分层工具与审批）**：按扫描阶段拆出静态/报告等独立可执行工具，保持每个工具的幂等键与
  失败隔离；若接入更多可执行工具或不可信调用方，补人工确认/审批、更细策略与 OS 隔离。
- **H4（发布与评测）**：为 Harness 模式补独立评测与版本说明；无样本与账单证据前，不新增
  效率/准确率承诺。
