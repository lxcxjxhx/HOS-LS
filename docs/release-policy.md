# HOS-LS 研发与发布规范（Release Governance）

> 生效：2026-12-16。适用：`main` 分支、所有 PR、tag 与 GitHub Release。目标是把发布从
> “手工改版本号与手写说明”转为可校验、可回滚、可审计的流程；不改变现有扫描行为。

## 1. 基本原则

- **主干开发**：`main` 始终可发布；工作分支短生命周期，完成后经 PR 合入并删除。
- **逐节点合并**：一次节点一个 PR；前一个 PR 必须通过检查并合入后，才推进/合并下一个节点，
  不批量堆叠未验证改动。
- **不可变发布**：已发布 tag / GitHub Release 不改写、不移动；修复通过新版本发布。
- **用户视角的变更记录**：CHANGELOG 与 release note 面向使用者，不复制提交日志。
- **证据边界**：指标、成本、性能结论必须带样本、分母与限制；README 中的产品口径由
  `scripts/check_product_claims.py` 校验。

## 2. 版本号与 R00F00SP00 格式

从 `v0.3.11` 起，包版本使用 3 段 SemVer：`MAJOR.MINOR.PATCH`（`pyproject.toml` 与
`src/__init__.py` 为唯一真源；`pyproject.toml` 优先）。

**Release 编号 / 规范 tag：`R00F00SP00` 格式**：

```text
R{major:02d}F{minor:02d}SP{patch:02d}
```

| 字段 | SemVer 对应 | 含义 | 例（0.3.11） |
| --- | --- | --- | --- |
| `R00` | MAJOR | 发布线/大版本 | `R00` |
| `F00` | MINOR | 功能版本 | `F03` |
| `SP00` | PATCH | 服务包/修复版本 | `SP11` |

示例：`0.3.11` → **`R00F03SP11`**；`1.2.3` → `R01F02SP03`。每个分量范围 `0..99`，超出时
升级上一个分量或在 `release.py` 中显式扩展格式（不得静默截断）。

- **规范 tag**：新发布一律创建 annotated tag `R00F00SP00`（例如 `R00F03SP11`）；`release.yml`
  只监听该格式。
- **历史兼容**：既有 `v0.3.x` / 四段版本标签保留不动（不可变）；`0.3.10.0`、`0.3.9.1` 等
  四段版本只作为历史记录，新版本不再使用四段格式。
- **升级规则**（对齐 Conventional Commits 的变更语义）：

| 变更 | 版本递增 | 例 |
| --- | --- | --- |
| 破坏性变更（`BREAKING CHANGE:` / `!`） | MAJOR | `0.3.11 → 1.0.0` |
| 新功能（`feat`） | MINOR | `0.3.11 → 0.4.0` |
| bug/安全/文档/构建修复（`fix`、`perf` 等） | PATCH | `0.3.11 → 0.3.12` |
| 纯 chore/ci 且无发布价值 | 不发布版本 | 仍在 PR 中留痕 |

## 3. 分支、提交与 PR

- 分支命名：`feat/<topic>`、`fix/<topic>`、`docs/<topic>`、`chore/<topic>`、
  `release/<version>`。
- 提交：使用 Conventional Commits 前缀（`feat:` / `fix:` / `docs:` / `chore:` / `ci:` 等）；
  所有提交使用 `git commit -s` 附带 DCO `Signed-off-by`。
- PR：填写 `.github/PULL_REQUEST_TEMPLATE.md`；标题遵循 Conventional Commits；描述包含
  改动、验证、指标/成本口径、Release 处理（是否升版本、升级类型）。
- 合并：只能通过 PR 合入 `main`；使用 squash 合并后删除分支；合并前确保所有阻塞检查通过。
- 变更文件管理：按领域放入既有目录（`src/` 源码、`tests/` 测试、`docs/` 文档、`docs/releases/`
  发布说明、`scripts/` 维护脚本）；运行工件写入 `.gitignore` 已忽略目录，不提交密钥或运行产物。

## 4. 质量门禁

PR 与发布必须通过：

| 门禁 | 位置 | 说明 |
| --- | --- | --- |
| DCO 签名 | `.github/workflows/dco.yml` | 每个提交含 `Signed-off-by` |
| 致命 lint | `.github/workflows/ci.yml` | `flake8 --select=E9,F63,F7,F82` 阻塞 |
| 产品口径守卫 | `scripts/check_product_claims.py` | 指标算术、成本边界、禁用表述 |
| 发布元数据一致性 | `scripts/release.py check` | 版本、README 徽章、Dockerfile、release note、CHANGELOG、tag |
| 确定性单元套件 | `tests/unit/harness/`、`tests/unit/test_release_tooling.py` | stdlib-only，不依赖模型/API，CI 阻塞 |
| 安全扫描 | `.github/workflows/ci.yml` | 现有 bandit 工作流保持 |
| Release 工作流 | `.github/workflows/release.yml` | tag 校验后发布 GitHub Release，重复运行幂等 |

完整 pytest/类型检查仍作为改进项记录在案；不在本规范中把“未运行”写成“已通过”。

## 5. 发布步骤（每条发布均按此执行）

1. 从最新 `main` 切 `release/<version>` 分支。
2. 同步更新：`pyproject.toml`、`src/__init__.py`、`README.md` 徽章、`Dockerfile` LABEL。
3. 在 `CHANGELOG.md` 添加 `## [<version>] - <YYYY-MM-DD>` 小节，并创建
   `docs/releases/v<version>.md`，其中必须包含 `Release code：R00F00SP00`。
4. 本地运行：
   ```bash
   python scripts/release.py check
   python scripts/check_product_claims.py
   python -m unittest discover -s tests/unit/harness -p "test_*.py"
   python -m unittest discover -s tests/unit -p "test_release_tooling.py"
   ```
5. 提交 Release PR，等待 DCO、`lint-and-test`、`security-scan` 全绿后 squash 合入并删除分支。
6. 在合并后的 `main` 提交上创建并推送 annotated tag（规范 tag 为 `R00F00SP00`）：
   ```bash
   git tag -a R00F03SP11 -m "HOS-LS R00F03SP11 / v0.3.11"
   git push origin R00F03SP11
   ```
7. `.github/workflows/release.yml` 自动校验并创建 GitHub Release（notes 来自
   `docs/releases/v<version>.md`）；失败时先修流程再重跑，不手工绕过校验。
8. 复核：`gh release view <tag>` 与 `git log --oneline --decorate -3`，确认 tag 指向合并提交。

## 6. 热修复、回滚与废弃

- **回滚**：优先 revert 引入问题的 PR（走 PR + 检查），再发布新的 PATCH；禁止删除/重写已发布 tag。
- **热修复**：从最新 `main` 切短分支，按 PATCH 流程发布；不长期维护隐藏的补丁分支。
- **废弃**：在 CHANGELOG / release note 写明废弃项、替代方案与时间点；不静默移除兼容行为。

## 7. 文件职责速查

| 文件 | 职责 |
| --- | --- |
| `scripts/release.py` | 版本→R00F00SP00 映射与发布元数据校验 |
| `CHANGELOG.md` | 面向用户的版本变更总账（Keep a Changelog 风格） |
| `docs/releases/v<version>.md` | 单次发布说明（GitHub Release 正文来源） |
| `.github/workflows/release.yml` | tag 触发校验与 GitHub Release 发布 |
| `.github/PULL_REQUEST_TEMPLATE.md` | PR 必填信息与检查清单 |
| `docs/release-policy.md` | 本规范 |

## 8. 参考实践

检索并对照的公开一手资料：

- [Semantic Versioning 2.0.0](https://semver.org/)
- [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/)
- [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/)
- [Google Release Please](https://github.com/googleapis/release-please)
- [python-semantic-release 文档](https://python-semantic-release.readthedocs.io/en/latest/)
- [Developer Certificate of Origin](https://developercertificate.org/)

当前会话未找到可安装的发布管理专用 skill；本规范以上述公开规范和仓库现状为准，并在
`scripts/release.py` 中固化为可执行检查。

## 9. R00F00SP01 Go 重写与 legacy 迁移

- **节点编号**：`R00F00SP01` 是 Go Harness-first 重写的统一工作节点编号；P0 为文档/调研
  PR，不修改旧 Python 版本、不创建 tag。Go 首个正式发布版本与 package/tag 映射在 parity
  验收和 P1/P5 ADR 中确认；legacy `0.3.x` 仅保留关键安全修复。
- **Go 质量门禁**（P1 起）：`gofmt -l` 无输出、`go vet ./...`、`go test ./...`、
  Linux `go test -race ./...`、功能 smoke、产品口径/发布元数据守卫、DCO、PR 模板；
  外部工具缺失必须记录为 `not_run`，不得伪装为“无发现”。
- **构建与发布**：P5 提供跨平台 Go 二进制与 checksums；P6 完成 legacy 切换后才按本规范创建
  Go 正式 tag/GitHub Release。历史 Python tag/release 不改写、不移动。
- **Legacy 退出**：P6 前从 `v0.3.16` 基线创建 `legacy/python-0.3.x` 冻结分支；通过独立 PR
  从 `main` 移除旧 Python 产品代码/测试/旧发布脚本，并同步 README、Dockerfile、release
  workflow 与 claims 守卫。legacy 分支不再新增功能。
- 具体计划、调研与取舍分别见 [rewrite-plan.md](rewrite-plan.md)、
  [rewrite-research.md](rewrite-research.md)、[parity-matrix.md](parity-matrix.md) 与
  [ADR 0001](adr/0001-go-runtime.md)。
