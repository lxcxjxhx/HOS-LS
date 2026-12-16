"""End-to-end functional smoke checks for HOS-LS modules.

This is intentionally stdlib-driven (subprocess + unittest-style assertions) so it can
run in CI without pytest plugins. It exercises the real CLI, harness, MCP server,
dependency analyzer, reporting and governance guards, and writes a machine-readable
report plus a Markdown summary under ``artifacts/``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "vulnerable_code"
SQL_FIXTURE = FIXTURES / "sql_injection.py"


class SkipCheck(Exception):
    """Optional environment/module is unavailable for this run."""


def _env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        env.update(extra)
    return env


def _run(args: List[str], *, cwd: Path = ROOT, env: Optional[Dict[str, str]] = None,
         timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(cwd),
        env=_env(env),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
    )


def _run_cli(args: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
    return _run(["-m", "src.cli.main", *args], **kwargs)


def _combined(result: subprocess.CompletedProcess) -> str:
    return (result.stdout or "") + "\n" + (result.stderr or "")


def _findings_count(text: str) -> int:
    match = re.search(r"发现\s*(\d+)\s*个安全问题", text)
    if match:
        return int(match.group(1))
    match = re.search(r"Found\s+(\d+)\s+security issues", text)
    return int(match.group(1)) if match else 0


def _clip(text: str, limit: int = 3500) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


def check_cli_entry() -> tuple[str, str]:
    version = _run_cli(["--version"])
    out_version = _combined(version)
    assert version.returncode == 0, f"--version exit {version.returncode}: {out_version[-500:]}"
    assert "hos-ls, version" in out_version, out_version[-500:]

    help_result = _run_cli(["scan", "--help"])
    out_help = _combined(help_result)
    assert help_result.returncode == 0, f"scan --help exit {help_result.returncode}"
    for flag in ("--harness", "--static-only", "--skip-data-update", "--harness-dir"):
        assert flag in out_help, f"missing option in scan --help: {flag}"
    return "CLI version/help entry loads; scan options expose harness/static-only/skip-data-update", (
        out_version.strip().splitlines()[-1] + "\n" + "\n".join(
            line for line in out_help.splitlines() if "--harness" in line or "--static-only" in line
        )
    )


def check_static_scan_sql() -> tuple[str, str]:
    result = _run_cli([
        "scan", str(SQL_FIXTURE), "--static-only", "--skip-data-update",
    ])
    out = _combined(result)
    assert result.returncode == 0, f"scan exit {result.returncode}: {out[-1500:]}"
    assert "SQL Injection Detection" in out, "SQL injection rule did not fire"
    count = _findings_count(out)
    assert count >= 1, f"expected at least one finding, output tail: {out[-800:]}"
    return f"static-only scan completed with {count} findings; SQL Injection Detection present", _clip(out)


def check_static_scan_multi_rules() -> tuple[str, str]:
    result = _run_cli([
        "scan", str(FIXTURES), "--static-only", "--skip-data-update",
    ])
    out = _combined(result)
    assert result.returncode == 0, f"directory scan exit {result.returncode}: {out[-1500:]}"
    expected = [
        "SQL Injection Detection",
        "Command Injection Detection",
        "Cross-Site Scripting (XSS) Detection",
        "Hardcoded Credentials Detection",
    ]
    missing = [name for name in expected if name not in out]
    assert not missing, f"rules did not fire: {missing}"
    count = _findings_count(out)
    assert count >= 4, f"expected multiple findings, got {count}"
    evidence_lines = [line for line in out.splitlines() if "→ Found" in line or "安全事故" in line]
    selected = [line for line in evidence_lines if any(name in line for name in expected)]
    return f"fixture directory scan: {count} findings across static/rule layers", _clip(
        "\n".join(selected) + f"\n{out.splitlines()[-1] if out.splitlines() else ''}"
    )


def check_report_generation() -> tuple[str, str]:
    report_path = ROOT / "artifacts" / "functional-scan-report.html"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    if report_path.exists():
        report_path.unlink()
    result = _run_cli([
        "scan", str(SQL_FIXTURE), "--static-only", "--skip-data-update",
        "-o", str(report_path),
    ])
    out = _combined(result)
    assert result.returncode == 0, f"scan with report exit {result.returncode}: {out[-1200:]}"
    assert report_path.exists(), f"report not created: {report_path}"
    content = report_path.read_text(encoding="utf-8", errors="replace")
    assert "HOS-LS" in content and len(content) > 1000, "report missing expected content"
    return f"HTML report generated: {report_path.name} ({len(content)} chars)", _clip(content[:1500])


def check_harness() -> tuple[str, str]:
    hdir = ROOT / "artifacts" / "functional-harness"
    if hdir.exists():
        shutil.rmtree(hdir)
    hdir.mkdir(parents=True, exist_ok=True)
    result = _run_cli([
        "scan", str(SQL_FIXTURE), "--static-only", "--skip-data-update",
        "--harness", "--harness-dir", str(hdir),
    ])
    out = _combined(result)
    assert result.returncode == 0, f"harness scan exit {result.returncode}: {out[-1500:]}"
    run_dirs = sorted(p for p in hdir.iterdir() if p.is_dir())
    assert run_dirs, f"no harness run directory under {hdir}"
    run_id = run_dirs[-1].name
    run_dir = run_dirs[-1]
    for name in ("events.jsonl", "manifest.json", "result.json"):
        assert (run_dir / name).exists(), f"missing harness artifact: {name}"
    events = [json.loads(line) for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert events, "events.jsonl is empty"

    inspect_result = _run_cli(["harness", "inspect", run_id, "--harness-dir", str(hdir)])
    inspect_out = _combined(inspect_result)
    assert inspect_result.returncode == 0, f"harness inspect exit {inspect_result.returncode}: {inspect_out[-1200:]}"
    start = inspect_out.find("{")
    assert start >= 0, f"no inspect JSON in output: {inspect_out[-600:]}"
    data = json.loads(inspect_out[start:])
    summary = data.get("summary") or (data.get("manifest") or {}).get("summary") or {}
    assert data.get("status") == "completed", f"inspect status: {data.get('status')}"
    assert summary.get("findings", 0) >= 1, f"harness summary findings: {summary}"

    resume = _run_cli([
        "scan", str(SQL_FIXTURE), "--harness", "--harness-resume", run_id,
        "--harness-dir", str(hdir),
    ])
    resume_out = _combined(resume)
    assert resume.returncode == 0, f"harness resume exit {resume.returncode}: {resume_out[-1200:]}"
    assert "恢复" in resume_out or run_id in resume_out, f"resume output missing run id: {resume_out[-600:]}"
    return (
        f"harness run {run_id}: completed, {summary.get('findings')} findings, "
        f"{len(events)} events; inspect + completed-run resume OK",
        _clip(inspect_out),
    )


def _mcp_session(messages: List[Dict[str, Any]], env_extra: Dict[str, str]) -> List[Dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, "-m", "src.harness.mcp_server"],
        cwd=str(ROOT),
        env=_env(env_extra),
        input="".join(json.dumps(message) + "\n" for message in messages),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=90,
    )
    assert proc.returncode == 0, f"MCP server exit {proc.returncode}: {proc.stderr[-1200:]}"
    responses = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            responses.append(json.loads(line))
    return responses


def check_mcp() -> tuple[str, str]:
    hdir = ROOT / "artifacts" / "functional-mcp-harness"
    if hdir.exists():
        shutil.rmtree(hdir)
    hdir.mkdir(parents=True, exist_ok=True)
    env_extra = {
        "HOS_LS_HARNESS_DIR": str(hdir),
        "HOS_LS_HARNESS_ALLOWED_ROOTS": str(ROOT),
    }
    init = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "functional-smoke", "version": "1.0"}},
    }
    scan = {
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "security_scan",
                   "arguments": {"target": "tests/fixtures/vulnerable_code/sql_injection.py"}},
    }
    responses = {r.get("id"): r for r in _mcp_session([init, scan], env_extra)}
    assert 1 in responses and 2 in responses, f"missing MCP responses: {responses.keys()}"
    scan_result = responses[2].get("result", {})
    assert not scan_result.get("isError"), f"MCP security_scan error: {scan_result}"
    payload = json.loads(scan_result["content"][0]["text"])
    run_id = payload["run_id"]
    summary = payload.get("summary", {})
    assert summary.get("findings", 0) >= 1, f"MCP scan summary: {summary}"

    inspect = {
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "harness_inspect", "arguments": {"run_id": run_id}},
    }
    tools = {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}
    responses2 = {r.get("id"): r for r in _mcp_session([init, tools, inspect], env_extra)}
    tool_names = [t["name"] for t in responses2[4]["result"]["tools"]]
    assert "security_scan" in tool_names and "harness_inspect" in tool_names, tool_names
    inspect_result = responses2[3]["result"]
    assert not inspect_result.get("isError"), f"MCP harness_inspect error: {inspect_result}"
    inspect_payload = inspect_result["content"][0]["text"]
    assert run_id in inspect_payload and "findings" in inspect_payload, inspect_payload[:500]
    return (
        f"MCP stdio initialize/tools/list/tools/call OK; tools={tool_names}; "
        f"scan run {run_id} findings={summary.get('findings')}",
        _clip(json.dumps(payload, ensure_ascii=False, indent=2)),
    )


def check_dependency_supply_chain() -> tuple[str, str]:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from src.analyzers.dependency_chain_analyzer import _SupplyChainRiskAssessor
    from src.analyzers.dependency_models import DependencyInfo, Ecosystem, VersionRange

    assessor = _SupplyChainRiskAssessor()
    assert assessor._check_typosquatting([DependencyInfo(name="requests", ecosystem=Ecosystem.PYPI)]) == []
    typos = assessor._check_typosquatting([DependencyInfo(name="reqeusts", ecosystem=Ecosystem.PYPI)])
    assert len(typos) >= 1, "reqeusts typosquat was not detected"
    deprecated = assessor._check_unmaintained(
        [DependencyInfo(name="nose", ecosystem=Ecosystem.PYPI),
         DependencyInfo(name="requests", ecosystem=Ecosystem.PYPI)]
    )
    assert [w.dependency_name for w in deprecated] == ["nose"], deprecated
    rng = VersionRange(raw_spec=">=1.0.0,<2.0.0", min_version="1.0.0", max_version="2.0.0")
    assert rng.matches("1.9.9") and not rng.matches("1.0.0rc1") and not rng.matches("2.0.0")
    return (
        "typosquat/deprecated/VersionRange checks OK: reqeusts detected, requests clean, "
        "1.0.0rc1 excluded from >=1.0.0",
        _clip(json.dumps({
            "typo": [w.message for w in typos],
            "deprecated": [w.dependency_name for w in deprecated],
            "prerelease_rc1_matches": rng.matches("1.0.0rc1"),
        }, ensure_ascii=False, indent=2)),
    )


def check_pure_ai_mock() -> tuple[str, str]:
    """Exercise the real Pure-AI CLI path against a local OpenAI-compatible mock."""
    from scripts.mock_llm_server import MockLLMServer

    artifact_dir = ROOT / "artifacts" / "functional-pure-ai"
    work_dir = ROOT / "artifacts" / "functional-pure-ai-cwd"
    config_path = ROOT / "artifacts" / "functional-pure-ai-config.json"
    for path in (artifact_dir, work_dir):
        if path.exists():
            shutil.rmtree(path)
        path.mkdir(parents=True, exist_ok=True)
    config_path.parent.mkdir(parents=True, exist_ok=True)

    with MockLLMServer(str(SQL_FIXTURE)) as server:
        config = {
            "ai": {
                "provider": "openai",
                "model": "mock-model",
                "api_key": "test-key",
                "base_url": server.base_url,
                "enabled": True,
                "request_timeout": 30,
                "modules": {
                    "pure_ai": {"provider": "openai", "model": "mock-model"}
                },
            },
            "scan": {"max_workers": 1, "cache_enabled": False, "incremental": False},
        }
        config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        env = {
            "PYTHONPATH": str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""),
            "HOS_LS_CONFIG_PATH": str(config_path),
            "HOS_LS_AI_API_KEY": "test-key",
            "OPENAI_API_KEY": "",
            "ANTHROPIC_API_KEY": "",
            "DEEPSEEK_API_KEY": "",
            "DEEPINFRA_API_KEY": "",
            "ALIYUN_API_KEY": "",
        }
        proc = _run(
            [
                "-m", "src.cli.main", "scan", str(SQL_FIXTURE), "--pure-ai",
                "--skip-data-update", "--harness", "--harness-dir", str(artifact_dir),
            ],
            cwd=work_dir,
            env=env,
            timeout=180,
        )
        out = _combined(proc)
        assert proc.returncode == 0, f"pure-ai mock scan exit {proc.returncode}: {out[-1800:]}"
        requests = list(server.state.requests)
        agents = sorted({r["agent"] for r in requests if r.get("agent")})
        expected_agents = {"agent_0", "agent_1", "agent_2", "agent_3"}
        assert expected_agents <= set(agents), f"Pure-AI agents did not all call LLM: {agents}"
        assert "unknown" not in agents, f"mock server saw unknown prompt(s): {agents}"
        assert all(r["path"].endswith("/chat/completions") for r in requests), requests
        run_dirs = sorted(p for p in artifact_dir.iterdir() if p.is_dir())
        assert run_dirs, f"no pure-ai harness run directory under {artifact_dir}"
        result_path = run_dirs[-1] / "result.json"
        assert result_path.exists(), f"missing pure-ai result.json: {result_path}"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        findings = result.get("findings", [])
        ai_findings = [
            f for f in findings if (f.get("metadata") or {}).get("source") == "ai_analysis"
        ]
        assert ai_findings, f"no ai_analysis finding in pure-ai result: {findings}"
        return (
            f"Pure-AI CLI pipeline succeeded against local OpenAI-compatible mock: "
            f"agents={agents}, requests={len(requests)}, ai_findings={len(ai_findings)}, "
            f"status={ai_findings[0].get('status')}",
            _clip(json.dumps({
                "mock_requests": requests,
                "run_id": run_dirs[-1].name,
                "findings": [
                    {
                        "rule_id": f.get("rule_id"),
                        "rule_name": f.get("rule_name"),
                        "severity": f.get("severity"),
                        "status": f.get("status"),
                        "source": (f.get("metadata") or {}).get("source"),
                    }
                    for f in findings
                ],
                "cli_tail": out.splitlines()[-12:],
            }, ensure_ascii=False, indent=2)),
        )


def check_quality_guards() -> tuple[str, str]:
    claims = _run(["scripts/check_product_claims.py"])
    assert claims.returncode == 0, _combined(claims)[-1000:]
    release = _run(["scripts/release.py", "check"])
    assert release.returncode == 0, _combined(release)[-1000:]
    return "product claims guard + release metadata guard both pass", _clip(_combined(claims) + "\n" + _combined(release))


CHECKS: List[tuple[str, str, str, Callable[[], tuple[str, str]]]] = [
    ("cli_entry", "CLI entry / options", "CLI & config", check_cli_entry),
    ("static_scan_sql", "Static SQL rule scan", "Static / rule engine", check_static_scan_sql),
    ("static_scan_multi", "Multi-rule fixture scan", "Static / rule engine", check_static_scan_multi_rules),
    ("report_generation", "HTML report generation", "Reporting", check_report_generation),
    ("harness", "Harness run / inspect / resume", "Harness", check_harness),
    ("mcp", "MCP stdio / security_scan / inspect", "MCP", check_mcp),
    ("pure_ai_mock", "Pure-AI CLI pipeline (mock LLM)", "Pure AI", check_pure_ai_mock),
    ("dependency", "Dependency supply-chain checks", "Dependency analyzer", check_dependency_supply_chain),
    ("guards", "Product claims + release guards", "Governance", check_quality_guards),
]


def _full_suite_evidence(path: Optional[Path]) -> Optional[Dict[str, Any]]:
    if not path or not path.exists():
        return None
    root = ET.parse(path).getroot()
    suite = root.find("testsuite") if root.tag == "testsuites" else root
    if suite is None:
        return None
    attrs = suite.attrib
    tests = int(attrs.get("tests", 0))
    failures = int(attrs.get("failures", 0))
    errors = int(attrs.get("errors", 0))
    skipped = int(attrs.get("skipped", 0))
    return {
        "tests": tests,
        "passed": tests - failures - errors - skipped,
        "failed": failures + errors,
        "skipped": skipped,
        "time": attrs.get("time", ""),
        "source": str(path),
    }


def _write_markdown(report: Dict[str, Any], path: Path) -> None:
    lines = [
        "# HOS-LS 全功能模块实际测试报告",
        "",
        "> 复现：`python scripts/functional_smoke.py`；演示视频由 `scripts/record_functional_demo.py` "
        "从本报告渲染 HTML 台账并录制（`artifacts/video/hos-ls-full-functional-tests.webm`）。",
        "",
        f"- 生成时间：{report['generated_at']}",
        f"- 版本：{report['version']}",
        f"- Git：{report['git_commit']}",
        f"- 功能检查：{report['summary']['passed']}/{report['summary']['total']} 通过，"
        f"{report['summary']['failed']} 失败（耗时 {report['summary']['duration_ms']} ms）",
        "",
        "## 功能检查",
        "",
        "| 检查 | 模块 | 状态 | 耗时 | 结果 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for check in report["checks"]:
        lines.append(
            f"| `{check['id']}` {check['name']} | {check['module']} | {check['status']} | "
            f"{check['duration_ms']} ms | {check['detail']} |"
        )
    lines += ["", "## 证据摘录", ""]
    for check in report["checks"]:
        lines += [f"### {check['name']}（{check['status']}）", "", "```text", check["evidence"], "```", ""]
    full = report.get("full_suite")
    if full:
        lines += [
            "## 全量 pytest（独立运行记录）", "",
            f"- 总计 {full['tests']}，通过 {full['passed']}，跳过 {full['skipped']}，失败 {full['failed']}",
            f"- 耗时 {full['time']} 秒；来源 `{full['source']}`", "",
        ]
    skipped_checks = [c for c in report["checks"] if c["status"] == "skipped"]
    if skipped_checks:
        lines += ["## 跳过项", ""]
        lines += [f"- `{c['id']}`：{c['detail']}" for c in skipped_checks]
        lines.append("")
    path.write_text(
        "\n".join(line.rstrip() for line in "\n".join(lines).splitlines()) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-output", default=str(ROOT / "artifacts" / "functional-report.json"))
    parser.add_argument("--md-output", default=str(ROOT / "artifacts" / "functional-report.md"))
    parser.add_argument("--pytest-junit", default=str(ROOT / "artifacts" / "pytest-junit.xml"))
    args = parser.parse_args()

    sys.path.insert(0, str(ROOT))
    try:
        from src import __version__
    except Exception:
        __version__ = "unknown"
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(ROOT), text=True,
            capture_output=True, timeout=10,
        ).stdout.strip() or "unknown"
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"], cwd=str(ROOT),
            text=True, capture_output=True, timeout=10,
        ).stdout.strip()
        if dirty:
            commit += "-dirty"
    except Exception:
        commit = "unknown"

    started = time.time()
    checks = []
    for check_id, name, module, fn in CHECKS:
        t0 = time.time()
        try:
            detail, evidence = fn()
            status = "passed"
        except SkipCheck as exc:
            detail, evidence, status = str(exc), "", "skipped"
        except Exception as exc:
            status = "failed"
            detail = f"{type(exc).__name__}: {exc}"
            evidence = _clip(traceback.format_exc())
        entry = {
            "id": check_id,
            "name": name,
            "module": module,
            "status": status,
            "duration_ms": int((time.time() - t0) * 1000),
            "detail": detail,
            "evidence": evidence,
        }
        checks.append(entry)
        print(f"[{status.upper():7}] {check_id:20} {detail}")

    passed = sum(1 for c in checks if c["status"] == "passed")
    failed = sum(1 for c in checks if c["status"] == "failed")
    skipped = sum(1 for c in checks if c["status"] == "skipped")
    report = {
        "schema_version": "1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "version": __version__,
        "git_commit": commit,
        "summary": {
            "total": len(checks),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "duration_ms": int((time.time() - started) * 1000),
        },
        "checks": checks,
        "full_suite": _full_suite_evidence(Path(args.pytest_junit)),
    }
    json_path = Path(args.json_output)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path = Path(args.md_output)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    _write_markdown(report, md_path)
    print(f"report: {json_path}")
    print(f"markdown: {md_path}")
    print(f"summary: {passed}/{len(checks)} passed, {failed} failed, {skipped} skipped")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
