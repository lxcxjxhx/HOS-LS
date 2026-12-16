"""Minimal MCP stdio server exposing the built-in HOS-LS scan tool.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio).
Supported methods: initialize, ping, tools/list, tools/call (security_scan only).
Python logging/scan output is redirected to stderr during tool execution so the
protocol stream on stdout stays clean. No third-party MCP SDK is required.

Run from a checkout:
    python -m src.harness.mcp_server
"""

from __future__ import annotations

from contextlib import redirect_stdout
import json
import os
import sys
from typing import Any, Callable, Iterable, Mapping, Optional, TextIO

from src import __version__
from src.harness import DEFAULT_ARTIFACT_ROOT, builtin_tool_specs
from src.harness.policy import allowed_roots_from_env, resolve_target_within_roots

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")


def _default_scan_handler(target: str) -> Any:
    # Lazy imports keep the protocol module stdlib-only for tests/embedding.
    from src.core.config import ConfigManager
    from src.harness import HarnessRunner

    config = ConfigManager.load()
    artifact_root = os.environ.get("HOS_LS_HARNESS_DIR") or DEFAULT_ARTIFACT_ROOT
    return HarnessRunner(artifact_root).run_scan(target, config)


class McpHarnessServer:
    """Small, single-threaded MCP stdio server for ``security_scan``."""

    def __init__(
        self,
        scan_handler: Optional[Callable[[str], Any]] = None,
        allowed_roots: Optional[Iterable[Any]] = None,
    ) -> None:
        self._scan_handler = scan_handler or _default_scan_handler
        if allowed_roots is None:
            self._allowed_roots = allowed_roots_from_env()
        else:
            self._allowed_roots = tuple(allowed_roots)

    @staticmethod
    def _tool_defs():
        return [
            {
                "name": spec["name"],
                "description": spec["description"],
                "inputSchema": spec["input_schema"],
            }
            for spec in builtin_tool_specs()
        ]

    @staticmethod
    def _result(request_id: Any, result: Mapping[str, Any]) -> dict:
        return {"jsonrpc": "2.0", "id": request_id, "result": dict(result)}

    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    def _call_scan(self, arguments: Any) -> dict:
        if not isinstance(arguments, Mapping):
            return self._error(None, -32602, "arguments must be an object")
        if not isinstance(arguments.get("target"), str) or not arguments["target"].strip():
            return self._error(None, -32602, "target must be a non-empty string")
        extra = sorted(set(arguments) - {"target"})
        if extra:
            return self._error(None, -32602, f"unexpected argument(s): {', '.join(extra)}")
        try:
            resolved_target = resolve_target_within_roots(
                arguments["target"], self._allowed_roots
            )
            with redirect_stdout(sys.stderr):
                run = self._scan_handler(str(resolved_target))
            manifest = getattr(run, "manifest", {})
            summary = (
                dict(manifest.get("summary", {}))
                if isinstance(manifest, Mapping)
                else {}
            )
            payload = {
                "run_id": getattr(run, "run_id", None),
                "artifact_dir": str(getattr(run, "artifact_dir", "")),
                "summary": summary,
            }
            return {
                "content": [
                    {"type": "text", "text": json.dumps(payload, ensure_ascii=False, default=str)}
                ],
                "isError": False,
            }
        except Exception as exc:
            return {
                "content": [
                    {"type": "text", "text": f"{type(exc).__name__}: {exc}"}
                ],
                "isError": True,
            }

    def handle_message(self, message: Any) -> Optional[dict]:
        if not isinstance(message, Mapping):
            return self._error(None, -32600, "invalid request")
        request_id = message.get("id")
        is_notification = "id" not in message
        if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            if is_notification:
                return None
            return self._error(request_id, -32600, "invalid request")
        method = message["method"]
        params = message.get("params") or {}
        if is_notification or method.startswith("notifications/"):
            return None

        if method == "initialize":
            requested = (
                params.get("protocolVersion") if isinstance(params, Mapping) else None
            )
            version = (
                requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
            )
            return self._result(
                request_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "hos-ls-harness", "version": __version__},
                },
            )
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            return self._result(request_id, {"tools": self._tool_defs()})
        if method == "tools/call":
            if not isinstance(params, Mapping):
                return self._error(request_id, -32602, "params must be an object")
            name = params.get("name")
            if name != "security_scan":
                return self._error(request_id, -32602, f"unknown tool: {name}")
            result = self._call_scan(params.get("arguments") or {})
            if "error" in result:
                result["id"] = request_id
                return result
            return self._result(request_id, result)
        return self._error(request_id, -32601, f"method not found: {method}")

    def serve(self, stdin: TextIO, stdout: TextIO) -> int:
        for raw_line in stdin:
            if not raw_line.strip():
                continue
            try:
                message = json.loads(raw_line)
            except ValueError:
                response = self._error(None, -32700, "parse error")
            else:
                response = self.handle_message(message)
            if response is not None:
                stdout.write(
                    json.dumps(response, ensure_ascii=True, separators=(",", ":")) + "\n"
                )
                stdout.flush()
        return 0


def main() -> None:
    raise SystemExit(McpHarnessServer().serve(sys.stdin, sys.stdout))


if __name__ == "__main__":
    main()
