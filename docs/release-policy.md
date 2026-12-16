# HOS-LS 研发与发布规范（Go v1 / Release Governance）

> 生效：2026-12-16。适用：`main`、PR、`R00F00SP00` tag 与 GitHub Release。
> `R00F00SP01` 对应 Go 首个正式版本 `0.0.1`；Python `0.3.16` 冻结在 `legacy/python-0.3.x`。

## 1. 基本原则

- **主干开发**：`main` 始终可发布；工作分支短生命周期，经 PR 合入后删除。
- **逐节点合并**：一个节点一个 PR；前一个 PR 通过检查并合入后再推进下一个节点。
- **不可变发布**：已发布 tag/release 不改写、不移动；修复通过新版本发布。
- **证据边界**：指标、成本、性能结论必须带样本、分母与限制。Go `0.0.1` 未复测历史 Python
  50 对指标与成本记录；在新证据包完成前不得写成 Go 版本或稳定承诺。
- **统一检查**：元数据/边界表述由 `scripts/check_go_release.py` 校验；Go 质量门禁由
  `.github/workflows/go-ci.yml` 执行。

## 2. 版本号与 R00F00SP00 格式

版本唯一真源：`internal/version/version.go` 的 `Version`（3 段 SemVer）。

```text
Release 编号/tag：R{major:02d}F{minor:02d}SP{patch:02d}
```

| 字段 | SemVer 对应 | 示例（0.0.1） |
| --- | --- | --- |
| `R00` | MAJOR | `R00` |
| `F00` | MINOR | `F00` |
| `SP01` | PATCH | `SP01` |

- `0.0.1` → `R00F00SP01`；`1.2.3` → `R01F02SP03`；每个分量 0..99。
- 新发布创建 annotated tag `R00F00SP00`；历史 Python `v0.3.x` 与 `R00F03SPxx` tag 保持不可变。
- `R00F00SP01` 是 Go 重写与首个正式 Go 版本的统一编号；后续版本按 SemVer/Conventional Commits
  递增（breaking → MAJOR；feat → MINOR；fix → PATCH）。

## 3. 分支、提交与 PR

- 分支：`feat/<topic>`、`fix/<topic>`、`docs/<topic>`、`chore/<topic>`、`release/<version>`。
- 提交：Conventional Commits + DCO `Signed-off-by`（`git commit -s`）。
- PR：遵循 `.github/PULL_REQUEST_TEMPLATE.md`，说明改动、验证、指标/成本边界、Release 处理。
- 合并：只能经 PR 合入 `main`；squash 合并后删除工作分支；阻塞检查全绿后合并。
- 文件职责：Go 源码在 `cmd/`、`internal/`；Go 测试在包内 `*_test.go` 与 `tests/functional/`；
  fixtures 在 `tests/fixtures/`；文档在 `docs/`；维护脚本在 `scripts/`；发布说明在
  `docs/releases/`。运行产物位于 `.gitignore` 的 `artifacts/`、`.hos-ls/runs/`、`bin/`、`dist/`。

## 4. 质量门禁

PR 与发布必须通过：

| 门禁 | 位置 | 说明 |
| --- | --- | --- |
| DCO | `.github/workflows/dco.yml` | 每个提交包含 `Signed-off-by` |
| Go CI | `.github/workflows/go-ci.yml` | release 元数据/claims、gofmt、go vet、go test、Linux race、构建、功能 smoke |
| 发布元数据与边界 | `scripts/check_go_release.py check` | 版本、tag、README 徽章、Dockerfile、release notes、CHANGELOG、禁用表述 |
| 功能黑盒 | `scripts/go_functional_smoke.py` | CLI/静态/报告/Harness/audit/mock AI/baseline/deps/skills/MCP，动态报告 |
| 外部工具缺失 | coverage/结果 | `not_run`/`tool_error` 不得伪装为“无发现” |
| Release 工作流 | `.github/workflows/release.yml` | tag 校验、测试、跨平台构建、checksums、GitHub Release 幂等发布 |

## 5. 发布步骤

1. 从最新 `main` 切 `release/<version>` 分支。
2. 同步更新：
   - `internal/version/version.go` 的 `Version`；
   - `README.md` 徽章（`Version-v<version>`、`Release-R00F00SPxx`）与当前能力/边界；
   - `Dockerfile` 的 `LABEL version="<version>"`；
   - `CHANGELOG.md` 添加 `## [<version>] - <YYYY-MM-DD>`；
   - 创建 `docs/releases/v<version>.md`，正文包含 `Release code：R00F00SP00`。
3. 本地运行：
   ```bash
   python3 scripts/check_go_release.py check
   gofmt -l .        # 无输出
   go vet ./...
   go test ./...
   python3 scripts/go_functional_smoke.py
   python3 scripts/build_go_binaries.py
   ```
4. 提交 Release PR，等待 DCO 与 Go CI 全绿后 squash 合入并删除分支。
5. 在合并提交创建并推送 annotated tag：
   ```bash
   git tag -a R00F00SP01 -m "HOS-LS R00F00SP01 / v0.0.1"
   git push origin R00F00SP01
   ```
6. `.github/workflows/release.yml` 校验元数据、运行测试/功能 smoke、构建 6 平台二进制与
   checksums，并幂等创建/更新 GitHub Release 资产（notes 来自 `docs/releases/v<version>.md`）。
7. 演示视频/poster 可由 `scripts/record_go_functional_demo.py` 从真实 smoke 报告生成，并作为
   release asset 上传（不提交二进制大文件到 git）。
8. 复核 `gh release view <tag>`、assets 与 tag 指向的提交。

## 6. 热修复、回滚与废弃

- 回滚：优先 revert 并走 PR/新 PATCH 发布；禁止删除/重写已发布 tag。
- 热修复：从最新 `main` 切短分支，按 PATCH 流程发布。
- 废弃：在 CHANGELOG/release note 写明替代方案；旧 Python 版本仅在 `legacy/python-0.3.x`
  保留，不新增功能。

## 7. 文件职责速查

| 文件 | 职责 |
| --- | --- |
| `scripts/check_go_release.py` | 版本→R00F00SP00 映射、元数据与边界表述校验 |
| `internal/version/version.go` | 包版本唯一真源 |
| `CHANGELOG.md` | 面向用户的版本变更总账 |
| `docs/releases/v<version>.md` | 单次发布说明（GitHub Release 正文） |
| `.github/workflows/go-ci.yml` | PR / main Go 质量门禁 |
| `.github/workflows/release.yml` | tag 发布、跨平台构建与 GitHub Release |
| `scripts/build_go_binaries.py` | 6 平台候选构建与 checksums |
| `scripts/go_functional_smoke.py` | 真实二进制功能黑盒与动态报告 |
| `scripts/record_go_functional_demo.py` | 数据驱动演示视频录制 |
| `docs/release-policy.md` | 本规范 |

## 8. Legacy

- 冻结分支：`legacy/python-0.3.x`，指向 Python `0.3.16 / R00F03SP16` 的提交基线。
- `main` 不再构建/测试 Python 产品；旧 Python 代码、测试、配置、旧发布脚本已由 P6 移除。
- 历史 `v0.3.x`、`R00F03SPxx` tag/release 不改写、不移动；Go 首个正式版本为 `0.0.1 / R00F00SP01`。
