"""Local OpenAI-compatible mock LLM server for offline Pure-AI functional tests.

This is a deterministic test fixture, not a scanner feature: it lets the real
PureAIAnalyzer / MultiAgentPipeline / OpenAI provider call path run end-to-end
against localhost without external API keys. Each agent is identified from the
prompt contract markers and receives a minimal schema-valid JSON response.

Run standalone:
    python scripts/mock_llm_server.py --port 8765 --target tests/fixtures/vulnerable_code/sql_injection.py
"""

from __future__ import annotations

import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class MockLLMState:
    def __init__(self, target_path: str) -> None:
        self.target_path = str(Path(target_path).resolve())
        self.requests: List[Dict[str, Any]] = []
        self.lock = threading.Lock()

    def line_snippet(self) -> Tuple[int, str]:
        try:
            lines = Path(self.target_path).read_text(encoding="utf-8").splitlines()
        except Exception:
            return 1, ""
        for index, line in enumerate(lines, 1):
            if "objects.raw(" in line or ".raw(" in line:
                return index, line.strip()
        for index, line in enumerate(lines, 1):
            if line.strip():
                return index, line.strip()
        return 1, ""

    def response_for(self, prompt: str) -> tuple[str, Dict[str, Any]]:
        line_no, snippet = self.line_snippet()
        location = f"{self.target_path}:{line_no}"
        evidence = {
            "type": "code_line",
            "location": location,
            "reason": "用户输入直接进入动态 SQL 查询",
            "confidence": 0.9,
            "code_snippet": snippet,
            "source_agent": "Agent-Mock",
        }
        if "提取代码结构化上下文信息" in prompt:
            agent = "agent_0"
            payload = {
                "file_function": "处理用户输入并执行 SQL 查询",
                "dependencies": [],
                "key_functions": [],
                "input_sources": [],
                "file_relationships": [],
                "security_hotspots": [],
            }
        elif "提取输入源、危险操作、数据流路径" in prompt:
            agent = "agent_1"
            payload = {
                "input_sources": [],
                "dangerous_operations": [],
                "data_flows": [],
                "suspicious_points": [],
                "dependencies": [],
            }
        elif "系统性地**枚举**所有**可能安全风险" in prompt:
            agent = "agent_2"
            payload = {
                "risks": [
                    {
                        "risk_type": "SQL注入",
                        "vuln_type": "security_vuln",
                        "severity": "HIGH",
                        "location": location,
                        "description": "用户输入直接拼接进 SQL 查询",
                        "signal_id": "RISK-1",
                        "signal_state": "NEW",
                        "evidence": [evidence],
                    }
                ],
                "signal_tracking": {
                    "total_signals": 1,
                    "signals_new": 1,
                    "signals_confirmed": 0,
                    "signals_rejected": 0,
                    "signals_refined": 0,
                },
            }
        elif "验证上游风险信号是否真实存在" in prompt:
            agent = "agent_3"
            payload = {
                "vulnerabilities": [
                    {
                        "title": "SQL注入",
                        "vuln_type": "security_vuln",
                        "severity": "HIGH",
                        "location": location,
                        "description": "用户输入直接拼接进 SQL 查询，可读取任意数据",
                        "signal_id": "RISK-1",
                        "signal_state": "CONFIRMED",
                        "verification_decision": "CONFIRMED",
                        "verification_reason": "位置与代码片段均实际存在，输入未参数化",
                        "cwe_id": "CWE-89",
                        "cvss_score": "8.8",
                        "confidence_score": 0.9,
                        "recommendation": "使用参数化查询替代字符串拼接",
                        "evidence": [evidence],
                    }
                ],
                "signal_tracking": {
                    "total_signals": 1,
                    "signals_new": 0,
                    "signals_confirmed": 1,
                    "signals_rejected": 0,
                    "signals_refined": 0,
                },
            }
        elif "基于已验证漏洞构建完整攻击链" in prompt:
            agent = "agent_4"
            payload = {
                "attack_chains": [
                    {
                        "name": "SQL注入数据读取链",
                        "signal_id": "CHAIN-1",
                        "linked_signal_ids": ["RISK-1"],
                        "steps": [
                            {
                                "step": 1,
                                "description": "构造恶意查询并触发 SQL 执行",
                                "prerequisites": [],
                                "payload": "' OR 1=1--",
                                "evidence": [evidence],
                            }
                        ],
                        "final_impact": "读取任意用户数据",
                        "severity": "HIGH",
                        "evidence": [evidence],
                    }
                ],
                "signal_tracking": {
                    "total_signals": 1,
                    "signals_new": 1,
                    "signals_confirmed": 0,
                    "signals_rejected": 0,
                    "signals_refined": 0,
                },
            }
        elif "验证攻击链是否真实可行" in prompt:
            agent = "agent_5"
            payload = {
                "adversarial_analysis": [
                    {
                        "attack_chain_name": "SQL注入数据读取链",
                        "verdict": "ACCEPT",
                        "confidence": 0.9,
                        "reason": "代码实际拼接用户输入且无参数化防御",
                        "counter_arguments": [],
                        "evidence": [evidence],
                        "requires_human_review": False,
                        "challenged_signal_id": "CHAIN-1",
                    }
                ],
                "cross_agent_agreement": [
                    {
                        "signal_id": "CHAIN-1",
                        "signal_type": "attack_chain",
                        "original_agent": "Agent-4",
                        "current_state": "CONFIRMED",
                        "evidence_chain": [evidence],
                        "confirmed_by": ["Agent-5"],
                        "rejected_by": [],
                        "refined_by": [],
                    }
                ],
            }
        elif "基于对抗验证结果给出最终漏洞裁决" in prompt:
            agent = "final_decision"
            payload = {
                "final_findings": [
                    {
                        "vulnerability": "SQL注入",
                        "location": location,
                        "severity": "HIGH",
                        "status": "CONFIRMED",
                        "confidence": "HIGH",
                        "evidence": [evidence],
                        "recommendation": "使用参数化查询替代字符串拼接",
                    }
                ],
                "summary": {
                    "total_vulnerabilities": 1,
                    "valid_vulnerabilities": 1,
                    "high_severity_count": 1,
                },
            }
        else:
            agent = "unknown"
            payload = {}
        return agent, payload


class MockLLMHandler(BaseHTTPRequestHandler):
    state: Optional[MockLLMState] = None

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            body = {}
        messages = body.get("messages") or []
        content = ""
        if messages:
            last = messages[-1]
            content = last.get("content", "") if isinstance(last, dict) else str(last)
            if isinstance(content, list):
                content = "\n".join(
                    str(part.get("text", "")) for part in content if isinstance(part, dict)
                )
        state = self.state or MockLLMState(".")
        agent, payload = state.response_for(str(content))
        with state.lock:
            state.requests.append({"agent": agent, "path": self.path, "prompt_chars": len(str(content))})
        response = {
            "id": f"chatcmpl-mock-{len(state.requests)}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": body.get("model", "mock-model"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": json.dumps(payload, ensure_ascii=False)},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
        }
        data = json.dumps(response, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        data = json.dumps({"status": "ok", "requests": len(self.state.requests) if self.state else 0}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class MockLLMServer:
    """Context manager that serves an OpenAI-compatible /v1 endpoint on localhost."""

    def __init__(self, target_path: str, port: int = 0) -> None:
        self.state = MockLLMState(target_path)
        handler = type("BoundMockLLMHandler", (MockLLMHandler,), {"state": self.state})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def __enter__(self) -> "MockLLMServer":
        self.thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    with MockLLMServer(args.target, port=args.port) as server:
        print(f"mock LLM listening at {server.base_url}")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
