# HOS-LS 全功能模块实际测试报告

> 复现：`python scripts/functional_smoke.py`；演示视频由 `scripts/record_functional_demo.py` 从本报告渲染 HTML 台账并录制（`artifacts/video/hos-ls-full-functional-tests.webm`）。

- 生成时间：2026-12-16T17:00:36+0800
- 版本：0.3.16
- Git：767a5b9f-dirty
- 功能检查：9/9 通过，0 失败（耗时 30062 ms）

## 功能检查

| 检查 | 模块 | 状态 | 耗时 | 结果 |
| --- | --- | --- | --- | --- |
| `cli_entry` CLI entry / options | CLI & config | passed | 2396 ms | CLI version/help entry loads; scan options expose harness/static-only/skip-data-update |
| `static_scan_sql` Static SQL rule scan | Static / rule engine | passed | 3060 ms | static-only scan completed with 2 findings; SQL Injection Detection present |
| `static_scan_multi` Multi-rule fixture scan | Static / rule engine | passed | 3074 ms | fixture directory scan: 38 findings across static/rule layers |
| `report_generation` HTML report generation | Reporting | passed | 2854 ms | HTML report generated: functional-scan-report.html (95984 chars) |
| `harness` Harness run / inspect / resume | Harness | passed | 5772 ms | harness run run-20261216T090020Z-42a5be48: completed, 2 findings, 4 events; inspect + completed-run resume OK |
| `mcp` MCP stdio / security_scan / inspect | MCP | passed | 2461 ms | MCP stdio initialize/tools/list/tools/call OK; tools=['security_scan', 'harness_inspect']; scan run run-20261216T090024Z-d1edde09 findings=2 |
| `pure_ai_mock` Pure-AI CLI pipeline (mock LLM) | Pure AI | passed | 9548 ms | Pure-AI CLI pipeline succeeded against local OpenAI-compatible mock: agents=['agent_0', 'agent_1', 'agent_2', 'agent_3'], requests=4, ai_findings=1, status=WEAK |
| `dependency` Dependency supply-chain checks | Dependency analyzer | passed | 561 ms | typosquat/deprecated/VersionRange checks OK: reqeusts detected, requests clean, 1.0.0rc1 excluded from >=1.0.0 |
| `guards` Product claims + release guards | Governance | passed | 333 ms | product claims guard + release metadata guard both pass |

## 证据摘录

### CLI entry / options（passed）

```text
hos-ls, version 0.3.16
  --harness                       启用可选 Harness 模式（事件日志 + 运行工件；默认保持原扫描路径）
  --harness-dir DIRECTORY         Harness 运行工件目录（默认 .hos-ls/harness）
  --harness-resume RUN_ID         恢复指定 Harness 运行（需同时加 --harness；目标路径以记录为准）
  --static-only                   仅执行静态分析
```

### Static SQL rule scan（passed）

```text
┌────────────────────────────────────────────────┐
│ ╔══════════════════════════════════════╗       │
│ ║       HOS-LS Security Scanner v0.3.16      ║ │
│ ║  Hybrid Open-Source + LLM Security Audit  ║  │
│ ╚══════════════════════════════════════════╝   │
└────────────────────────────────────────────────┘
[DEBUG] 扫描缓存管理器初始化成功
[DEBUG] AST 分析器初始化成功
[DEBUG] 安全扫描器初始化完成，规则注册表已就绪（仅用于知识库检索）
[DEBUG] 本地语义分析器已启用
[!] NVD vulnerability DB unavailable, using built-in DB
[DEBUG] 漏洞数据管理器初始化成功
[DEBUG] 关联文件预加载器初始化失败: No module named
'src.analysis.file_dependency_graph'
[DEBUG] 工具编排器初始化失败: No module named 'src.tools'
[DEBUG] 沙盒执行器初始化失败: No module named 'src.sandbox'
[DEBUG] 创建扫描会话: ae0c8c46
[DEBUG] 扫描会话已创建: ae0c8c46
[DEBUG] 原始目标路径:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] 解析后目标路径:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] 目标是否存在: True
[DEBUG] 目标是否为目录: False
[SCAN] Scanning target:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[TIME] Start time: 2026-12-16 17:00:11
deepseek: 未配置 API key
[OK] Found 1 files
[TOOL] Analyzing files...
[SCAN] Evaluating file priority...
[DEBUG] 使用优先级策略: balanced
[DEBUG] 文件优先级评估完成，总计 1 个文件
[DEBUG] 高优先级: 0, 中优先级: 0, 低优先级: 0
[TOOL] Analyzing files...
[DEBUG] 分析文件:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
(优先级: info, 分数: 0.09)
[DEBUG] 文件类型: python, 分析配置: {'static': True, 'rule': True, 'library':
False, 'web': False, 'ai': False}
Scanning file: sql_injection.py
[DEBUG] 使用 AST 分析器分析:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] AST 分析未发现问题:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] 使用 CST 分析器分析:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] CST 分析未发现问题:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] 执行 RAG 知识库检索分析:
C:\1AAA-PROJECT\HOS\HOS-LS\tests\fixtures\vulnerable_code\sql_injection.py
[DEBUG] RAG 知识库检索分析失败: No module named 'src.storage'
→ Found SQL Injection Detection
→ Found Insecure Direct Object Reference (IDOR)
[DEBUG] 文件分析完成，发现 2 个问题
[OK] Found 2 security issues
[INFO] Evaluating vulnerability priority...
[INFO] Analyzing cross-file vulnerabilities...
[DEBUG] 多文件分析模块导入失败: No module named
'src.analysis.cross_file_analyzer'
[INFO] Summarizing results...
[DEBUG] 开始执行本地攻击链分析
[DEBUG] 本地攻击链分析失败: No module named 'psycopg2'

[TIME] Scan duration: 0.28 seconds
[OK] Scan completed
[DEBUG] 扫描完成，总计发现 2 个问题
[CACHE] 扫描缓存已保存: ae0c8c46

✓ 扫描完成
  发现 2 个安全问题

NVD数据库文件不存在: None
NVD数据库不可用
```

### Multi-rule fixture scan（passed）

```text
→ Found Command Injection Detection
→ Found SQL Injection Detection
→ Found Hardcoded Credentials Detection
→ Found Hardcoded Credentials Detection
→ Found Hardcoded Credentials Detection
→ Found Hardcoded Credentials Detection
→ Found Hardcoded Credentials Detection
→ Found Hardcoded Credentials Detection
→ Found Hardcoded Credentials Detection
→ Found Cross-Site Scripting (XSS) Detection
NVD数据库不可用
```

### HTML report generation（passed）

```text
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HOS-LS 安全扫描报告</title>
    <script defer src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script defer src="https://cdn.jsdelivr.net/npm/mermaid/dist/mermaid.min.js"></script>
    <script defer src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.8.0/highlight.min.js"></script>
    <style>
        :root {
            --bg-primary: #0f1117;
            --bg-secondary: #161a22;
            --bg-card: #1c2128;
            --critical: #ff4d4f;
            --critical-bg: rgba(255, 77, 79, 0.15);
            --high: #ff8c42;
            --high-bg: rgba(255, 140, 66, 0.15);
            --medium: #ffd166;
            --medium-bg: rgba(255, 209, 102, 0.15);
            --low: #3ddc97;
            --low-bg: rgba(61, 220, 151, 0.15);
            --info: #8b949e;
            --info-bg: rgba(139, 148, 158, 0.15);
            --text-primary: #e6edf3;
            --text-secondary: #8b949e;
            --text-muted: #6e7681;
            --border: rgba(255, 255, 255, 0.08);
            --border-light: rgba(255, 255, 255, 0.12);
            --primary: #6f42c1;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            backgrou
```

### Harness run / inspect / resume（passed）

```text
┌────────────────────────────────────────────────┐
│ ╔══════════════════════════════════════╗       │
│ ║       HOS-LS Security Scanner v0.3.16      ║ │
│ ║  Hybrid Open-Source + LLM Security Audit  ║  │
│ ╚══════════════════════════════════════════╝   │
└────────────────────────────────────────────────┘
{
  "schema_version": "1",
  "run_id": "run-20261216T090020Z-42a5be48",
  "status": "completed",
  "target": "C:\\1AAA-PROJECT\\HOS\\HOS-LS\\tests\\fixtures\\vulnerable_code\\sql_injection.py",
  "tools": [
    "security_scan"
  ],
  "events_count": 4,
  "attempt": 1,
  "summary": {
    "scan_status": "completed",
    "findings": 2,
    "by_severity": {
      "critical": 1,
      "high": 1
    }
  },
  "error": null,
  "created_at": "2026-12-16T09:00:20.375252+00:00",
  "result_file": "result.json",
  "artifact_dir": "C:\\1AAA-PROJECT\\HOS\\HOS-LS\\artifacts\\functional-harness\\run-20261216T090020Z-42a5be48",
  "manifest": {
    "schema_version": "1",
    "run_id": "run-20261216T090020Z-42a5be48",
    "mode": "harness",
    "profile": "scan",
    "status": "completed",
    "target": "C:\\1AAA-PROJECT\\HOS\\HOS-LS\\tests\\fixtures\\vulnerable_code\\sql_injection.py",
    "created_at": "2026-12-16T09:00:20.372675+00:00",
    "finished_at": "2026-12-16T09:00:20.650016+00:00",
    "tools": [
      "security_scan"
    ],
    "artifacts": {
      "events": "events.jsonl",
      "result": "result.json"
    },
    "summary": {
      "scan_status": "completed",
      "findings": 2,
      "by_severity": {
        "critical": 1,
        "high": 1
      }
    },
    "artifact_hashes": {
      "events.jsonl": "5913ee70ef666c7722b2544ce920989741c48a105d1ce60646194e6638a38b1d",
      "result.json": "64ee9bf4e94c011cc9fd64b0656c26f0ec866918617473fc6220020023ee1b05"
    }
  }
}
```

### MCP stdio / security_scan / inspect（passed）

```text
{
  "run_id": "run-20261216T090024Z-d1edde09",
  "artifact_dir": "C:\\1AAA-PROJECT\\HOS\\HOS-LS\\artifacts\\functional-mcp-harness\\run-20261216T090024Z-d1edde09",
  "summary": {
    "scan_status": "completed",
    "findings": 2,
    "by_severity": {
      "critical": 1,
      "high": 1
    }
  }
}
```

### Pure-AI CLI pipeline (mock LLM)（passed）

```text
{
  "mock_requests": [
    {
      "agent": "agent_0",
      "path": "/v1/chat/completions",
      "prompt_chars": 4321
    },
    {
      "agent": "agent_1",
      "path": "/v1/chat/completions",
      "prompt_chars": 3095
    },
    {
      "agent": "agent_2",
      "path": "/v1/chat/completions",
      "prompt_chars": 7110
    },
    {
      "agent": "agent_3",
      "path": "/v1/chat/completions",
      "prompt_chars": 21009
    }
  ],
  "run_id": "run-20261216T090029Z-2c4aa0cd",
  "findings": [
    {
      "rule_id": "SQL注入",
      "rule_name": "SQL注入",
      "severity": "high",
      "status": "WEAK",
      "source": "ai_analysis"
    }
  ],
  "cli_tail": [
    "NVD数据库不可用",
    "NVD数据库文件不存在: None",
    "Failed to initialize fallback provider anthropic: Invalid port: ':1]'",
    "Failed to initialize fallback provider aliyun: Aliyun API 密钥未设置，请设置 ALIYUN_API_KEY 环境变量或配置 aliyun.api_key",
    "[KeyManager] deepinfra API key 未设置",
    "Failed to initialize fallback provider deepinfra: DeepInfra API 密钥未设置",
    "NVD数据库文件不存在: None",
    "NVD数据库不可用，模糊匹配将使用基础模式",
    "NVD数据库文件不存在: None",
    "NVD数据库不可用，模糊匹配将使用基础模式",
    "Verification signal RISK-1 not found in tracker (Agent-2 original signals), may be a new signal from Agent-3",
    "Signal CHAIN-DET-1 update blocked - in cooldown (5.0s remaining), requested by Agent-5"
  ]
}
```

### Dependency supply-chain checks（passed）

```text
{
  "typo": [
    "依赖 'reqeusts' 与知名包 'requests' 名称高度相似，可能存在名称抢注（typosquatting）风险。请确认这是预期的包而非仿冒包。"
  ],
  "deprecated": [
    "nose"
  ],
  "prerelease_rc1_matches": false
}
```

### Product claims + release guards（passed）

```text
OK: product metric/cost claims and boundary wording are consistent


OK: release 0.3.16 (R00F03SP16) metadata is consistent
```

## 全量 pytest（独立运行记录）

- 总计 549，通过 521，跳过 28，失败 0
- 耗时 141.668 秒；来源 `C:\1AAA-PROJECT\HOS\HOS-LS\artifacts\pytest-junit.xml`
