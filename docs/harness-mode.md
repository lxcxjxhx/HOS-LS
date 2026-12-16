# HOS-LS Harness 模式（可选架构，H1）

> 更新：2026-12-16。状态：已实现 H1。默认 `hos-ls scan` 路径不变，`--harness` 才进入本模式。

## 1. 为什么加 Harness 模式

HOS-LS 原有扫描入口是一条完整的 `scan_sync(target)` 调用，适合人工运行；当它要被
AI coding agent、CI 编排器或外部 Harness 调用时，还缺少三样东西：

1. **明确的工具契约**：调用方需要知道有哪些工具、参数是什么，而不是只能读 CLI 文本；
2. **可审计的执行记录**：每次运行要有稳定 run id、顺序事件、结果工件，失败也要留痕；
3. **渐进式架构升级**：新模式必须是可选项，不能破坏已在使用的 `scan` 与 `--pure-ai`。

H1 只补这三样，把现有 `SecurityScanner` 包成一个带工具注册、事件日志和运行工件的
Harness 驱动器；**不重写扫描器，不改变任何检测逻辑**。

## 2. 使用方式

```bash
# 原有模式（默认，行为不变）
hos-ls scan . --pure-ai

# 可选 Harness 模式：仍复用同一个扫描器与配置
hos-ls scan . --pure-ai --harness

# 指定工件根目录
hos-ls scan . --pure-ai --harness --harness-dir .hos-ls/harness
```

`--harness` 与原有 `-c`、`--pure-ai`、`--output` 等参数兼容；未加 `--harness` 时不创建
Harness 工件，仍走原代码路径。`--output` 仍按原逻辑生成报告。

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

当前内置工具只有一个：`security_scan(target)`，直接调用现有 `scanner.scan_sync`。工具注册表
会校验必填参数、拒绝未知工具和重复注册；H2 再按真实需求拆出更多扫描阶段工具，不为了
看起来像多 Agent 而造空工具。

## 4. 编程入口

```python
from src.harness import HarnessRunner
from src.core.config import ConfigManager

config = ConfigManager.load()
run = HarnessRunner().run_scan(".", config)
print(run.run_id, run.artifact_dir, run.manifest["summary"])
```

注入自定义 scanner（`scan_sync(target)` 接口）可脱离模型/API 做测试；见
`tests/unit/harness/test_harness_mode.py`。

## 5. 与 DeepSeek Harness 的产品模式对照

对照依据是当前安装的 DeepSeek Harness 文档（入口 profile、事件溯源 Session、工具 schema
与程序化 `ctx.agents` API）；这里描述的是设计借鉴，不是功能等价声明。

| 能力维度 | DSH 的产品化做法 | HOS-LS H1 实现 | 当前不做 / 后续节点 |
| --- | --- | --- | --- |
| 入口模式 | 默认、headless、SDK、ACP 等多 profile | `scan` 默认模式保留；`--harness` 可选模式 | H2 再评估独立 headless/SDK 入口 |
| 工具契约 | 工具注册 + JSON 输入 schema + 执行日志 | `ToolRegistry` + `ToolSpec`（`security_scan` 的 JSON schema） | 当前仅 1 个内置工具，无外部工具注册协议 |
| 会话记录 | 仅追加、事件溯源，可派生/回放/恢复 | `events.jsonl` 仅追加、带递增 seq | 暂不支持 resume/replay/fork/compaction |
| 产物管理 | 会话持久化、投影、查询 | 每 run 独立目录 + manifest 摘要 + sha256 校验 | 暂无保留期/清理策略与 SQLite 查询 |
| 编程入口 | `ctx.agents.create()/resume()` | `HarnessRunner.run_scan()` | 暂无 JSON-RPC/SDK server；无 `resume()` |
| 扩展机制 | 插件组合包与 hooks | 工具注册类与可注入 scanner | H3 再评估插件/策略钩子，不先造空扩展点 |
| 权限边界 | 工具执行前的批准/沙箱策略 | 只运行本地扫描器，不新增任意命令执行能力 | H3 若接入外部工具再补策略与人工确认 |

## 6. 后续节点（单独 PR）

- **H2（恢复与分层工具）**：从 `events.jsonl` 重建运行状态，支持安全 resume；按扫描阶段
  拆出静态/报告工具，先确保幂等和失败隔离，再扩大工具数量。
- **H3（外部 Harness 接入）**：提供 machine-readable 单次运行输出/CLI 协议或 MCP 工具包装，
  让 DeepSeek Harness 等调用方以 `security_scan` 工具调用 HOS-LS；同时补执行策略与确认边界。
- **H4（发布与评测）**：为 Harness 模式补独立评测与版本说明；无样本与账单证据前，不新增
  效率/准确率承诺。
