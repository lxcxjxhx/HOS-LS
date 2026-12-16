"""Minimal MCP stdio server exposing HOS-LS harness tools.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio).
Supported methods: initialize, ping, tools/list, tools/call for ``security_scan``
and the read-only ``harness_inspect``. Python logging/scan output is redirected
to stderr during tool execution so the protocol stream on stdout stays clean.
No third-party MCP SDK is required.

Run from a checkout:
    python -m src.harness.mcp_server
"""

from __future__ import annotations

from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable, Iterable, Mapping, Optional, TextIO

from src import __version__
from src.harness import DEFAULT_ARTIFACT_ROOT, builtin_tool_specs
from src.harness.policy import allowed_roots_from_env, resolve_target_within_roots

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")


def _artifact_root() -> Any:
    return os.environ.get("HOS_LS_HARNESS_DIR") or DEFAULT_ARTIFACT_ROOT


def _default_scan_handler(target: str) -> Any:
    # Lazy imports keep the protocol module stdlib-only for tests/embedding.
    from src.core.config import ConfigManager
    from src.harness import HarnessRunner

    config = ConfigManager.load()
    return HarnessRunner(_artifact_root()).run_scan(target, config)


def _default_inspect_handler(run_id: str) -> Mapping[str, Any]:
    from src.harness import HarnessRunner

    return HarnessRunner(_artifact_root()).inspect(run_id)


class McpHarnessServer:
    """Small, single-threaded MCP stdio server for scan + inspect tools."""

    def __init__(
        self,
        scan_handler: Optional[Callable[[str], Any]] = None,
        inspect_handler: Optional[Callable[[str], Mapping[str, Any]]] = None,
        allowed_roots: Optional[Iterable[Any]] = None,
    ) -> None:
        self._scan_handler = scan_handler or _default_scan_handler
        self._inspect_handler = inspect_handler or _default_inspect_handler
        if allowed_roots is None:
            self._allowed_roots = allowed_roots_from_env()
        else:
            self._allowed_roots = tuple(allowed_roots)

    @staticmethod
    def _tool_defs():
        tools = [
            {
                "name": spec["name"],
                "description": spec["description"],
                "inputSchema": spec["input_schema"],
            }
            for spec in builtin_tool_specs()
        ]
        tools.append(
            {
                "name": "harness_inspect",
                "description": "Inspect a persisted harness run without executing a scan.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"run_id": {"type": "string"}},
                    "required": ["run_id"],
                    "additionalProperties": False,
                },
            }
        )
        return tools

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

    def _call_inspect(self, arguments: Any) -> dict:
        if not isinstance(arguments, Mapping):
            return self._error(None, -32602, "arguments must be an object")
        run_id = arguments.get("run_id")
        if not isinstance(run_id, str) or not run_id.strip():
            return self._error(None, -32602, "run_id must be a non-empty string")
        extra = sorted(set(arguments) - {"run_id"})
        if extra:
            return self._error(None, -32602, f"unexpected argument(s): {', '.join(extra)}")
        if Path(run_id).name != run_id or run_id in {".", ".."}:
            return self._error(None, -32602, "run_id must be a simple name")
        try:
            info = self._inspect_handler(run_id)
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(dict(info), ensure_ascii=False, default=str),
                    }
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
            if name == "security_scan":
                result = self._call_scan(params.get("arguments") or {})
            elif name == "harness_inspect":
                result = self._call_inspect(params.get("arguments") or {})
            else:
                return self._error(request_id, -32602, f"unknown tool: {name}")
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
