# H4 产品化计划：在现有模式之上补 Harness 闭环

> 状态：H4a/H4b/H4c 已完成并随 `v0.1.0` / `R00F01SP00` 发布；H5a 已完成并随 `v0.2.0` /
> `R00F02SP00` 发布；H5b 已完成并随 `v0.3.0` / `R00F03SP00` 发布；H4d 暂缓（未实施）；
> H5c 为计划。更新：2026-12-18。
> 基线：Go `v0.0.1` / `R00F00SP01`，`main` `f6e56fdf`。
> 节点完成前不把计划写成已交付能力，也不预填基准数字。

## 1. 目标与边界

`scan`（确定性静态扫描）和 `audit`（候选收集 + 可选独立 AI 验证）继续保留为默认入口。
Harness 继续是可选、可审计的执行外壳，新增能力只补齐“运行—观察—恢复—接入”闭环：

- 调用方能用同一份工具契约发现、执行和恢复 `security_scan` / `audit_review`；
- 运行者能只读地列出、回放、检查一次运行，不执行扫描器、不改写工件；
- coding agent / MCP 客户端获得同一套只读会话观察能力，不额外暴露写操作或任意命令；
- 每个节点独立分支、独立 PR、DCO 签名；纯文档节点不升版本，功能节点在里程碑 PR 中统一升版。

**沿用 v1 边界**：默认只读源码；不执行目标代码、不引入通用 Agent 循环、不把模型自证写成
`CONFIRMED`；外部工具缺失仍记为 `not_run` / `tool_error`。插件体系、Web/TUI、远程执行、
向量检索与自动 PoC 不因“对标”而加入。

## 2. 对标依据：DeepSeek Harness 0.2.2-rc.5

参考本机安装的 DeepSeek Harness 文档（`dsh` 0.2.2-rc.5，`docs/user/` 与
`docs/subsystems/`）：入口 profile、事件溯源会话、工具 schema、技能与插件组合、持久化与
恢复、审批和边界策略。这里只提炼与安全审计 Harness 相关的产品形态，**不宣称功能等价**。

| 维度 | DSH 的产品化做法 | HOS-LS 当前事实（v0.0.1） | H4 只补什么 |
| --- | --- | --- | --- |
| 入口模式 | 默认/headless/SDK/ACP 等多 profile | `scan`/`audit` 默认入口 + 可选 `--harness`；CLI/MCP | 保持入口不变，补机器可读运行观察 |
| 工具契约 | 注册工具 + 闭合 schema + 调用事件 | `harness tools` 只列 `security_scan`；MCP 列 3 个工具；`audit_review` 契约未从 CLI 统一导出 | 统一内建注册表，导出真实全部工具 |
| 会话与恢复 | 事件溯源、派生/恢复、持久化查询 | `security_scan` 可恢复；`audit_review` 的失败运行缺少恢复所需注册表，且参数未记录 `use_ai`/`sast` | 让已记录的审计运行可正确重试 |
| 观察面 | 会话查询、回放、投影视图 | 只有 `harness inspect`；无 run 列表、无 CLI 回放 | `list` + `replay`，只读且校验哈希 |
| Agent 接入 | 多入口共享会话与工具 | MCP 只有执行与单 run inspect | 增加只读 `harness_list` / `harness_replay` |
| 持久化治理 | 会话存储、清理与升级路径 | 每 run 独立目录 + sha256；无列表/保留策略 | 先做可验证的列表与损坏显式标记，清理另立节点 |
| 权限边界 | 工具执行前批准、沙箱与策略 | allowed roots + 闭合 schema；不执行目标代码 | 不新增可执行面；只读工具不扩大写入权限 |

## 3. 节点与验收

| 节点 | 分支/类型 | 交付 | 完成门禁 | Release 处理 |
| --- | --- | --- | --- | --- |
| H4a 工具注册表与恢复闭环（已完成） | `feat/harness-tool-registry-resume` | 在 harness 包内统一注册 `security_scan`、`audit_review`；`harness tools` 导出两者；审计调用参数记录 `use_ai`、`sast`；`harness resume` 依据配置重建审计注册表 | PR #110：单测覆盖两个工具契约、已完成审计恢复零 provider 调用、失败审计恢复保留 AI/SAST 选项；Go 测试 + smoke 10/10 | 已随 v0.1.0 升 MINOR |
| H4b 运行列表与回放（已完成） | `feat/harness-list-replay` | `harness list` 只读列出运行（无效运行 `valid=false` + 错误）；`harness replay RUN_ID` 只读输出校验后的事件序列 | PR #111：空目录、倒序、损坏运行不阻断列表、回放校验序号/哈希、events 字节不变；smoke 10/10 | 已随 v0.1.0 升 MINOR |
| H4c MCP 只读观察面（已完成） | `feat/mcp-harness-observation` | MCP 增加只读 `harness_list`、`harness_replay`，复用 H4b 逻辑与闭合 schema | PR #112：in-memory + 真实 stdio tools/list/call；只读注解；stdout 纯协议 JSON；MCP 工具 5 个 | 已随 v0.1.0 升 MINOR |
| H4d 可复现基准脚本（暂缓） | `chore/go-product-benchmark` | 未实施：本轮没有可引用的性能结论需求，不生成未经验证的数字 | 若要启用：固定环境、重复次数、median/p95 计算透明；报告不声称模型准确率或成本 | 评测资产，不升版本 |
| H4 release（已完成） | `release/v0.1.0` | 同步版本元数据、README、CHANGELOG、`docs/releases/v0.1.0.md`；annotated tag `R00F01SP00` 与 GitHub Release | 发布 PR 检查、tag 校验、6 平台构建、checksums 与 Release 资产复核 | MINOR：新增可观察、可恢复、可接入能力 |

## 4. 文件与产出管理

- Go 实现集中在 `internal/harness/`、`internal/mcp/`、`cmd/hos-ls/`；测试放对应包
  `*_test.go`；跨进程黑盒补充放 `scripts/go_functional_smoke.py`。
- 文档更新本轮计划的节点事实表，以及 `docs/rewrite-plan.md` 的里程碑状态；发布说明只写
  已由测试/原始报告验证的结果。
- 运行产物保持忽略：`artifacts/`、`bin/`、`dist/`、`.hos-ls/runs/`；不把二进制、密钥或
  本地 provider 配置提交到 git。
- 每节点从最新 `main` 切短分支，Conventional Commits + `git commit -s`；PR 通过后 squash
  合并并删除分支。PR 描述记录实际运行的命令与结果，未运行项写明原因。
- 不移动历史 tag/release；`legacy/python-0.3.x` 不新增功能。

## 5. 指标纪律

- H4 的“指标”是行为验收：工具数量、契约覆盖、只读不变量、恢复调用次数、smoke 通过数；
  每个数字必须来自对应测试或黑盒输出。
- 性能只写本机、固定 fixture、明确重复次数的观测值，不推导生产 SLA；不与 Python legacy
  的 50 对确认率/误报率或历史账单混用。
- 真实 AI 是可选项：默认验证使用本地 mock；真实 provider 结果单独注明样本与配置，
  不自动写入 release 结论。

## 6. 暂不做

- 不新增通用 shell、目标代码执行、写源码工具或自动提权面；
- 不引入第三方工具注册协议或动态插件；工具集合保持可枚举、可审计；
- 不实现 fork/compaction、SQLite 投影或保留期自动删除；先完成只读查询与损坏显式化，
  有真实使用证据后再评估；
- 不声称与 DSH 功能等价、性能相同或成本更低。

## 7. H5 后续：存储结果投影与运行治理

> 更新：2026-12-18。约束：节点合并后必须发布可用二进制并更新本机安装态；
> 不发布只能看代码、不能运行的功能。

| 节点 | 交付 | 验收门禁 | Release 处理 |
| --- | --- | --- | --- |
| H5a 存储结果重出报告（已完成） | `Runner.Result` 校验 completed 运行的 hash；CLI `harness report RUN_ID --format --output` 只读重出 JSON/SARIF/Markdown，不重新扫描/不调用 provider | PR #114：单测覆盖存储结果读取与 failed 运行拒绝；CLI/smoke 报告命令前后 events 字节不变 | 已随 `v0.2.0` / `R00F02SP00` 发布，并安装运行安装态 smoke |
| H5b MCP 结果投影（已完成） | 只读 `harness_result` 让 MCP 客户端直接取得已校验存储结果，不重新执行扫描 | PR #116：in-memory tools/list/call、只读注解、闭合 schema、越界 run_id 拒绝；真实 stdio smoke 返回 8 findings | 已随 `v0.3.0` / `R00F03SP00` 发布，并安装运行安装态 smoke |
| H5c 安全清理（计划） | `harness prune` 默认 dry-run，显式 apply 才删除；仅处理校验过的终态运行，拒绝符号链接/越界路径 | 单测覆盖 keep/age、dry-run 不删、损坏运行不删、apply 只删目标；CLI smoke | 有真实清理需求后实施并 MINOR 发布 |

H5a 的实现文件：`internal/harness/observe.go`、`cmd/hos-ls/main.go`、对应测试与功能 smoke；
计划与发布说明同步记录为对应版本的事实，不预填性能/准确率数字。
