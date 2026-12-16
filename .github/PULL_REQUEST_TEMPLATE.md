## 改动

<!-- 说明改了什么、为什么改；关联 issue / 节点编号。 -->

## 范围与影响

- [ ] 默认行为保持 / 变化说明：
- [ ] 涉及文件与目录（源码 / 测试 / 文档 / 发布）：
- [ ] 指标、成本或安全口径（若涉及，给出分母、样本与边界）：

## 验证

<!-- 列出实际运行的命令与结果；未运行的说明原因。 -->

```bash
python scripts/release.py check
python scripts/check_product_claims.py
python -m unittest discover -s tests/unit/harness -p "test_*.py"
python -m unittest discover -s tests/unit -p "test_release_tooling.py"
```

## Release 处理

- [ ] 纯文档/流程变更，不升版本
- [ ] 升版本：从 `__` 到 `__`（类型：MAJOR / MINOR / PATCH）
- [ ] 已更新 `changelog` 与 `docs/releases/v<version>.md`（含 `Release code：R00F00SP00`）
- [ ] 版本元数据（`pyproject.toml` / `src/__init__.py` / README 徽章 / `Dockerfile`）已同步

## 合并检查

- [ ] 提交带 DCO `Signed-off-by`（`git commit -s`）
- [ ] 改动集中在单一节点，已基于最新 `main` 并解决冲突
- [ ] 测试/文档/发布说明已同步；未提交密钥或运行产物
- [ ] 合并后删除工作分支
