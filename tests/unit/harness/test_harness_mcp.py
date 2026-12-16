"""Stdlib-only tests for the minimal MCP stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from src.harness.mcp_server import McpHarnessServer


class McpHarnessServerTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.inspected = []

        def scan_handler(target):
            self.calls.append(target)
            if Path(target).name == "boom":
                raise RuntimeError("scan failed")
            return SimpleNamespace(
                run_id="run-mcp",
                artifact_dir=Path(".hos-ls/harness/run-mcp"),
                manifest={"summary": {"findings": 2, "scan_status": "completed"}},
            )

        def inspect_handler(run_id):
            self.inspected.append(run_id)
            if run_id == "missing":
                raise FileNotFoundError("harness run does not exist")
            return {"run_id": run_id, "status": "completed", "events_count": 4}

        self.server = McpHarnessServer(
            scan_handler=scan_handler,
            inspect_handler=inspect_handler,
            allowed_roots=(),
        )

    def test_initialize_and_notification(self):
        init = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
            }
        )
        self.assertEqual(init["id"], 1)
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init["result"]["serverInfo"]["name"], "hos-ls-harness")
        self.assertIn("tools", init["result"]["capabilities"])

        self.assertIsNone(
            self.server.handle_message(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        )

    def test_tools_list_exposes_security_scan_contract(self):
        response = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        )

        tools = response["result"]["tools"]
        self.assertEqual([tool["name"] for tool in tools], ["security_scan", "harness_inspect"])
        self.assertEqual(tools[0]["inputSchema"]["required"], ["target"])
        self.assertIs(tools[0]["inputSchema"]["additionalProperties"], False)
        self.assertEqual(tools[1]["inputSchema"]["required"], ["run_id"])
        self.assertIs(tools[1]["inputSchema"]["additionalProperties"], False)

    def test_tools_call_runs_scan_and_returns_json_text(self):
        response = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {"target": "."}},
            }
        )

        result = response["result"]
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["run_id"], "run-mcp")
        self.assertEqual(payload["summary"]["findings"], 2)
        self.assertEqual(self.calls, [str(Path(".").resolve())])

    def test_tools_call_error_returns_tool_error_content(self):
        response = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {"target": "boom"}},
            }
        )

        result = response["result"]
        self.assertTrue(result["isError"])
        self.assertIn("RuntimeError: scan failed", result["content"][0]["text"])

    def test_invalid_arguments_and_unknown_tool_are_jsonrpc_errors(self):
        missing = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {}},
            }
        )
        self.assertEqual(missing["error"]["code"], -32602)
        self.assertEqual(missing["id"], 5)

        extra = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "security_scan",
                    "arguments": {"target": ".", "shell": "whoami"},
                },
            }
        )
        self.assertEqual(extra["error"]["code"], -32602)

        unknown = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "other", "arguments": {}},
            }
        )
        self.assertEqual(unknown["error"]["code"], -32602)
        self.assertEqual(self.calls, [])

    def test_tools_call_inspect_is_read_only_tool_with_json_result(self):
        response = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "harness_inspect", "arguments": {"run_id": "run-mcp"}},
            }
        )

        result = response["result"]
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["events_count"], 4)
        self.assertEqual(self.inspected, ["run-mcp"])
        self.assertEqual(self.calls, [])

    def test_inspect_errors_and_invalid_run_ids(self):
        missing = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "harness_inspect", "arguments": {"run_id": "missing"}},
            }
        )
        self.assertTrue(missing["result"]["isError"])
        self.assertIn("FileNotFoundError", missing["result"]["content"][0]["text"])

        for request_id, arguments in (
            (11, {}),
            (12, {"run_id": "../escape"}),
            (13, {"run_id": "run-mcp", "path": "/tmp"}),
        ):
            response = self.server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "tools/call",
                    "params": {"name": "harness_inspect", "arguments": arguments},
                }
            )
            self.assertEqual(response["error"]["code"], -32602)
        self.assertEqual(self.inspected, ["missing"])

    def test_serve_reads_lines_and_emits_one_response_each(self):
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "unknown/method"}),
            "not-json",
            "",
        ]
        stdin = io.StringIO("\n".join(lines) + "\n")
        stdout = io.StringIO()

        code = self.server.serve(stdin, stdout)

        self.assertEqual(code, 0)
        responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([r.get("id") for r in responses], [1, 2, 3, None])
        self.assertEqual(responses[1]["result"]["tools"][0]["name"], "security_scan")
        self.assertEqual(responses[2]["error"]["code"], -32601)
        self.assertEqual(responses[3]["error"]["code"], -32700)

    def test_scan_handler_stdout_is_redirection_safe(self):
        def noisy_handler(target):
            print("scanner chatter that must not reach protocol stdout")
            return SimpleNamespace(run_id="run-x", artifact_dir=".", manifest={"summary": {}})

        server = McpHarnessServer(scan_handler=noisy_handler)
        response = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {"target": "."}},
            }
        )
        self.assertFalse(response["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
