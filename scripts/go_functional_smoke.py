#!/usr/bin/env python3
"""Real black-box functional smoke for the Go rewrite (current release).

Builds the Go binary, runs CLI/static/report/harness/audit/baseline/mock-AI/MCP/skills
checks against real processes/files, and writes artifacts/go-functional-report.json.
No check hardcodes expected UI output; the report is the single source for later demos.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts" / "go-smoke"
REPORT_PATH = ROOT / "artifacts" / "go-functional-report.json"
FIXTURES = ROOT / "tests" / "fixtures" / "v1"


def find_go() -> str:
    found = shutil.which("go")
    if found:
        return found
    for candidate in (r"C:\Go\bin\go.exe", r"C:\Program Files\Go\bin\go.exe"):
        if Path(candidate).exists():
            return candidate
    raise SystemExit("go toolchain not found")


def build_binary(binary: Path | None = None) -> Path:
    if binary is not None:
        if not binary.is_file():
            raise SystemExit(f"installed binary not found: {binary}")
        return binary.resolve()
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if os.name == "nt" else ""
    path = ARTIFACTS / f"hos-ls{suffix}"
    subprocess.run(
        [find_go(), "build", "-trimpath", "-o", str(path), "./cmd/hos-ls"],
        cwd=ROOT, check=True,
    )
    return path


def run(binary: Path, args: list[str], env: dict[str, str] | None = None, timeout: int = 60):
    return subprocess.run(
        [str(binary), *args], cwd=ROOT, env=env or os.environ.copy(),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


class MockProviderHandler(BaseHTTPRequestHandler):
    calls: list[dict] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        MockProviderHandler.calls.append(payload)
        require(self.path.endswith("/chat/completions"), f"unexpected provider path: {self.path}")
        require(self.headers.get("Authorization") == "Bearer smoke-key", "missing provider auth")
        verdict = {
            "status": "confirmed", "confidence": 0.95,
            "reason": "mock independent verifier confirmed secret literal",
            "evidence_line": 1, "evidence_snippet": 'password = "smoke-secret"',
            "recommendation": "rotate the exposed secret",
        }
        body = json.dumps({
            "model": payload.get("model", "mock-model"),
            "choices": [{"message": {"content": json.dumps(verdict)}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        return


def start_mock_provider() -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockProviderHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def mcp_call(process: subprocess.Popen, payload: dict) -> None:
    process.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
    process.stdin.flush()


def mcp_response(process: subprocess.Popen, want_id: int) -> dict:
    while True:
        line = process.stdout.readline()
        require(bool(line), "MCP server closed stdout")
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"MCP stdout was not pure JSON-RPC: {line!r}") from exc
        require(isinstance(message, dict), "MCP stdout line is not a JSON object")
        if message.get("id") == want_id:
            return message


def current_release_code() -> str:
    return subprocess.check_output(
        [sys.executable, str(ROOT / "scripts" / "check_go_release.py"), "release-code"],
        cwd=ROOT, text=True,
    ).strip()


def check_cli_version(binary: Path) -> str:
    result = run(binary, ["version"])
    require(result.returncode == 0, f"version failed: {result.stderr}")
    expected = current_release_code()
    require(expected in result.stdout, f"release code {expected} missing: {result.stdout}")
    return result.stdout.strip()


def check_static_scan(binary: Path) -> str:
    result = run(binary, ["scan", "--static-only", "--format", "json", str(FIXTURES)])
    require(result.returncode == 0, f"scan failed: {result.stderr}")
    data = json.loads(result.stdout)
    require(data["status"] == "completed", "scan not completed")
    require(len(data["findings"]) == 8, f"expected 8 findings, got {len(data['findings'])}")
    rules = {finding["rule_id"] for finding in data["findings"]}
    require({"HOS001", "HOS002", "HOS003", "HOS004"} <= rules, f"missing rules: {rules}")
    files = {finding["location"]["file"] for finding in data["findings"]}
    require("safe.py" not in files and not any("node_modules" in f for f in files), f"unsafe scope: {files}")
    return f"8 findings across {len(rules)} rules; safe/ignored fixtures excluded"


def check_reports(binary: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="hos-ls-reports-") as tmp:
        markdown = run(binary, ["scan", "--static-only", "--format", "markdown", str(FIXTURES)])
        require(markdown.returncode == 0 and "HOS-LS Scan Report" in markdown.stdout, "markdown report failed")
        sarif_path = Path(tmp) / "report.sarif"
        sarif = run(binary, ["scan", "--static-only", "--format", "sarif", "--output", str(sarif_path), str(FIXTURES)])
        require(sarif.returncode == 0, f"sarif report failed: {sarif.stderr}")
        parsed = json.loads(sarif_path.read_text(encoding="utf-8"))
        require(parsed["version"] == "2.1.0" and len(parsed["runs"][0]["results"]) == 8, "unexpected SARIF")
    return "markdown + SARIF 2.1.0 (8 results)"


def check_harness(binary: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="hos-ls-harness-") as tmp:
        runs = Path(tmp) / "runs"
        tools_result = run(binary, ["harness", "tools"])
        require(tools_result.returncode == 0, f"harness tools failed: {tools_result.stderr}")
        tool_names = {tool["name"] for tool in json.loads(tools_result.stdout)["tools"]}
        require({"security_scan", "audit_review"} <= tool_names, f"missing built-in tools: {tool_names}")
        result = run(binary, ["scan", "--harness", "--harness-dir", str(runs), "--static-only", "--format", "json", str(FIXTURES)])
        require(result.returncode == 0, f"harness scan failed: {result.stderr}")
        directories = [p for p in runs.iterdir() if p.is_dir()]
        require(len(directories) == 1, "expected one harness run")
        run_id = directories[0].name
        inspect = run(binary, ["harness", "inspect", "--harness-dir", str(runs), run_id])
        require(inspect.returncode == 0, f"inspect failed: {inspect.stderr}")
        snapshot = json.loads(inspect.stdout)
        require(snapshot["status"] == "completed" and snapshot["attempt"] == 1, "unexpected snapshot")
        events_path = directories[0] / "events.jsonl"
        before = events_path.read_bytes()
        resume = run(binary, ["harness", "resume", "--harness-dir", str(runs), run_id])
        require(resume.returncode == 0, f"resume failed: {resume.stderr}")
        require(events_path.read_bytes() == before, "completed resume changed events.jsonl")
        reported = run(binary, ["harness", "report", "--harness-dir", str(runs), "--format", "markdown", run_id])
        require(reported.returncode == 0 and "HOS-LS Scan Report" in reported.stdout,
                f"harness report failed: {reported.stderr}")
        require(events_path.read_bytes() == before, "harness report changed events.jsonl")

        previous = {p.name for p in directories}
        audit = run(binary, ["audit", "--harness", "--harness-dir", str(runs), "--workflow", "unit-review", "--format", "json", str(FIXTURES)])
        require(audit.returncode == 0, f"harness audit failed: {audit.stderr}")
        new_directories = [p for p in runs.iterdir() if p.is_dir() and p.name not in previous]
        require(len(new_directories) == 1, "expected one harness audit run")
        audit_events = new_directories[0] / "events.jsonl"
        audit_before = audit_events.read_bytes()
        audit_resume = run(binary, ["harness", "resume", "--harness-dir", str(runs), new_directories[0].name])
        require(audit_resume.returncode == 0, f"audit resume failed: {audit_resume.stderr}")
        require(audit_events.read_bytes() == audit_before, "completed audit resume changed events.jsonl")

        listed = run(binary, ["harness", "list", "--harness-dir", str(runs)])
        require(listed.returncode == 0, f"harness list failed: {listed.stderr}")
        run_summaries = json.loads(listed.stdout)["runs"]
        require(len(run_summaries) == 2 and all(entry["valid"] for entry in run_summaries),
                f"unexpected run list: {run_summaries}")
        replay = run(binary, ["harness", "replay", "--harness-dir", str(runs), run_id])
        require(replay.returncode == 0, f"harness replay failed: {replay.stderr}")
        replay_data = json.loads(replay.stdout)
        require(replay_data["events"][0]["type"] == "run.started" and replay_data["events"][-1]["type"] == "run.completed",
                "unexpected replayed events")
        require(events_path.read_bytes() == before, "replay changed events.jsonl")
    return "tools/list/replay/report; scan+audit inspect/completed resume idempotent"


def check_audit_static(binary: Path) -> str:
    result = run(binary, ["audit", "--workflow", "unit-review", "--format", "json", str(FIXTURES)])
    require(result.returncode == 0, f"audit failed: {result.stderr}")
    data = json.loads(result.stdout)
    require(data["status"] == "completed" and len(data["findings"]) == 8, "unexpected audit result")
    coverage = data.get("coverage", {})
    require(coverage.get("workflow") == "unit-review" and coverage.get("ai_enabled") is False, "unexpected coverage")
    return "unit-review completed with 8 candidates; coverage present"


def check_audit_ai_mock(binary: Path) -> str:
    server, port = start_mock_provider()
    try:
        with tempfile.TemporaryDirectory(prefix="hos-ls-ai-") as tmp:
            target = Path(tmp) / "app.py"
            target.write_text('password = "smoke-secret"\n', encoding="utf-8")
            config = Path(tmp) / "hos-ls.v1.yaml"
            config.write_text(
                "ai:\n"
                "  provider: openai\n"
                "  model: mock-model\n"
                f"  base_url: http://127.0.0.1:{port}/v1\n"
                "  max_tokens: 128\n"
                "  timeout_seconds: 20\n"
                "audit:\n"
                "  workflow: unit-review\n"
                "  max_units: 5\n",
                encoding="utf-8",
            )
            MockProviderHandler.calls.clear()
            env = os.environ.copy()
            env["HOS_LS_AI_API_KEY"] = "smoke-key"
            result = run(binary, ["audit", "--ai", "--config", str(config), "--format", "json", str(target)], env=env)
            require(result.returncode == 0, f"mock AI audit failed: {result.stderr}")
            data = json.loads(result.stdout)
            require(len(data["findings"]) == 1, "expected one finding")
            finding = data["findings"][0]
            require(finding["status"] == "confirmed" and finding["confidence"] == 0.95, "verifier verdict not applied")
            require(any(item.get("source") == "ai_verifier" for item in finding["evidence"]), "missing AI evidence")
            require(data["coverage"].get("ai_verified") == 1, "coverage did not record verification")
            require(len(MockProviderHandler.calls) == 1, "expected one provider request")
    finally:
        server.shutdown()
        server.server_close()
    return "OpenAI-compatible mock confirmed finding; evidence/coverage verified"


def check_real_ai(binary: Path, config_path: str) -> str:
    require(bool(os.environ.get("HOS_LS_AI_API_KEY", "").strip()), "HOS_LS_AI_API_KEY is not set")
    require(Path(config_path).is_file(), f"real AI config not found: {config_path}")
    with tempfile.TemporaryDirectory(prefix="hos-ls-real-ai-") as tmp:
        target = Path(tmp) / "app.py"
        target.write_text('password = "secret-value-123"\n', encoding="utf-8")
        result = run(binary, ["audit", "--ai", "--config", str(config_path), "--format", "json", str(target)], timeout=120)
        require(result.returncode == 0, f"real AI audit failed: {result.stdout[-400:]} {result.stderr[-400:]}")
        data = json.loads(result.stdout)
        coverage = data.get("coverage", {})
        require(coverage.get("ai_enabled") is True, f"AI not enabled: {coverage}")
        require(coverage.get("ai_attempted", 0) >= 1, f"no AI verification attempted: {coverage}")
        require(coverage.get("ai_verified", 0) >= 1, f"AI verification did not validate: {coverage}")
        require(coverage.get("verification_failed", 0) == 0, f"AI verification failed: {coverage}")
        require(any(
            evidence.get("source") == "ai_verifier"
            for finding in data.get("findings", [])
            for evidence in finding.get("evidence", [])
        ), "missing ai_verifier evidence from real provider")
    return "real provider verified finding with validated evidence and coverage"


def check_baseline_diff(binary: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="hos-ls-baseline-") as tmp:
        target = Path(tmp) / "src"
        target.mkdir()
        source = target / "app.py"
        source.write_text('password = "first-secret"\n', encoding="utf-8")
        baseline = Path(tmp) / "baseline.json"
        first = run(binary, ["audit", "--workflow", "unit-review", "--write-baseline", str(baseline), "--format", "json", str(target)])
        require(first.returncode == 0, f"baseline write failed: {first.stderr}")
        require(baseline.exists(), "baseline file missing")
        source.write_text('password = "first-secret"\napi_key = "second-secret"\n', encoding="utf-8")
        second = run(binary, ["audit", "--workflow", "diff-review", "--baseline", str(baseline), "--format", "json", str(target)])
        require(second.returncode == 0, f"diff review failed: {second.stderr}")
        data = json.loads(second.stdout)
        require(len(data["findings"]) == 1, f"expected only new finding, got {len(data['findings'])}")
        require(data["findings"][0]["location"]["line"] == 2, "wrong new finding line")
        require(data["coverage"].get("baseline_filtered") == 1, "baseline filter count missing")
    return "baseline filtered unchanged finding; only added line reported"


def check_dependency_scan(binary: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="hos-ls-deps-") as tmp:
        target = Path(tmp)
        (target / "requirements.txt").write_text(
            "requests==2.31.0\nreqeusts==1.0.0\npycrypto==2.6.1\nflask\n", encoding="utf-8")
        (target / "package.json").write_text(
            '{\n  "dependencies": {\n    "express": "^4.18.0",\n    "exprses": "1.0.0",\n'
            '    "request": "2.88.2",\n    "lodash": "latest"\n  }\n}\n',
            encoding="utf-8")
        result = run(binary, ["scan", "--static-only", "--format", "json", str(target)])
        require(result.returncode == 0, f"dependency scan failed: {result.stderr}")
        data = json.loads(result.stdout)
        findings = data["findings"]
        require(len(findings) == 6, f"expected 6 dependency findings, got {len(findings)}")
        rules = {finding["rule_id"] for finding in findings}
        require({"HOSDEP001", "HOSDEP002", "HOSDEP003"} <= rules, f"missing dependency rules: {rules}")
        files = {finding["location"]["file"] for finding in findings}
        require(files == {"requirements.txt", "package.json"}, f"unexpected dependency files: {files}")
    return "requirements.txt + package.json: typosquat/deprecated/unpinned, safe deps skipped"


def check_skills(binary: Path) -> str:
    result = run(binary, ["skills", "list"])
    require(result.returncode == 0, f"skills list failed: {result.stderr}")
    data = json.loads(result.stdout)
    require(any(skill["name"] == "security-audit" for skill in data["skills"]), "builtin skill missing")
    return "security-audit skill listed with declarative schema"


def check_mcp_stdio(binary: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="hos-ls-mcp-") as tmp:
        env = os.environ.copy()
        env["HOS_LS_HARNESS_ALLOWED_ROOTS"] = str(FIXTURES)
        process = subprocess.Popen(
            [str(binary), "mcp", "serve", "--harness-dir", tmp],
            cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
        )
        try:
            mcp_call(process, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}}})
            initialized = mcp_response(process, 1)
            require(initialized["result"]["serverInfo"]["name"] == "hos-ls", "wrong MCP server")
            mcp_call(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            mcp_call(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tools = mcp_response(process, 2)["result"]["tools"]
            names = {tool["name"] for tool in tools}
            require({"security_scan", "audit_review", "harness_inspect", "harness_list", "harness_replay",
                     "harness_result"} <= names, f"missing MCP tools: {names}")
            for tool in tools:
                require(tool["inputSchema"].get("additionalProperties") is False, f"open schema: {tool['name']}")
            mcp_call(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "security_scan", "arguments": {"target": str(FIXTURES)}}})
            scan_message = mcp_response(process, 3)
            require(not scan_message["result"].get("isError"), "MCP security_scan returned error")
            scan = json.loads(scan_message["result"]["content"][0]["text"])
            require(scan["status"] == "completed" and len(scan["result"]["findings"]) == 8, "MCP scan result mismatch")
            mcp_call(process, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "harness_inspect", "arguments": {"run_id": scan["run_id"]}}})
            inspect_message = mcp_response(process, 4)
            snapshot = json.loads(inspect_message["result"]["content"][0]["text"])
            require(snapshot["status"] == "completed", "MCP inspect not completed")
            mcp_call(process, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                "name": "harness_list", "arguments": {}}})
            list_message = mcp_response(process, 5)
            listed = json.loads(list_message["result"]["content"][0]["text"])
            require(len(listed["runs"]) == 1 and listed["runs"][0]["valid"], f"unexpected MCP run list: {listed}")
            mcp_call(process, {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                "name": "harness_replay", "arguments": {"run_id": scan["run_id"]}}})
            replay_message = mcp_response(process, 6)
            replayed = json.loads(replay_message["result"]["content"][0]["text"])
            require(replayed["events"][0]["type"] == "run.started" and replayed["events"][-1]["type"] == "run.completed",
                    "unexpected MCP replay")
            mcp_call(process, {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
                "name": "harness_result", "arguments": {"run_id": scan["run_id"]}}})
            result_message = mcp_response(process, 7)
            stored = json.loads(result_message["result"]["content"][0]["text"])
            require(stored["status"] == "completed" and len(stored["findings"]) == 8,
                    "unexpected MCP stored result")
            process.stdin.close()
            process.wait(timeout=10)
            stderr_output = process.stderr.read()
            require(process.returncode == 0, f"MCP process exit {process.returncode}: {stderr_output}")
            require(stderr_output == "", f"MCP server wrote unexpected stderr: {stderr_output}")
        finally:
            if process.poll() is None:
                process.kill()
    return "stdio JSON-RPC initialize/tools-list/scan/inspect/list/replay/result; stdout pure JSON"


CHECKS = [
    ("cli_version", check_cli_version),
    ("static_scan", check_static_scan),
    ("report_formats", check_reports),
    ("harness_run_inspect_resume", check_harness),
    ("audit_static", check_audit_static),
    ("audit_ai_mock", check_audit_ai_mock),
    ("baseline_diff", check_baseline_diff),
    ("dependency_scan", check_dependency_scan),
    ("skills_list", check_skills),
    ("mcp_stdio", check_mcp_stdio),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=None, help="test an already-installed binary instead of building")
    parser.add_argument("--report", default=str(REPORT_PATH), help="report JSON output path")
    parser.add_argument("--real-ai-config", default=None, help="strict YAML config for an optional real AI provider check")
    args = parser.parse_args()
    binary = build_binary(Path(args.binary) if args.binary else None)
    report_path = Path(args.report)
    checks_spec = list(CHECKS)
    if args.real_ai_config:
        checks_spec.append(("audit_ai_real", lambda b: check_real_ai(b, args.real_ai_config)))
    checks = []
    for name, function in checks_spec:
        started = time.perf_counter()
        try:
            detail = function(binary)
            status = "passed"
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            detail = f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        entry = {"name": name, "status": status, "detail": detail, "duration_ms": round((time.perf_counter() - started) * 1000)}
        checks.append(entry)
        print(f"[{status.upper():6}] {name}: {detail}")
    passed = sum(1 for c in checks if c["status"] == "passed")
    version_text = check_cli_version(binary)
    release_match = re.search(r"R\d{2}F\d{2}SP\d{2}", version_text)
    report = {
        "schema_version": "1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip(),
        "binary": str(binary),
        "version": version_text,
        "release_code": release_match.group(0) if release_match else "",
        "real_ai_checked": bool(args.real_ai_config),
        "passed": passed,
        "failed": len(checks) - passed,
        "checks": checks,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"report: {report_path} ({passed}/{len(checks)} passed)")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
