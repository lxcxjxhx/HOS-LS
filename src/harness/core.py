"""Opt-in harness mode for HOS-LS scans.

This is a thin, dependency-free orchestration layer around the existing
``SecurityScanner``. Legacy ``scan`` stays the default path; ``--harness``
opts into explicit tool contracts, an append-only JSONL session log, and
per-run artifacts (manifest + result) under ``.hos-ls/harness``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple
from uuid import uuid4

SCHEMA_VERSION = "1"
DEFAULT_ARTIFACT_ROOT = Path(".hos-ls") / "harness"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def default_run_id() -> str:
    return f"run-{_utc_now().strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:8]}"


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n"


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(_json_text(payload), encoding="utf-8")
    tmp.replace(path)


@dataclass(frozen=True)
class ToolSpec:
    """One callable harness tool with a JSON-Schema-like input contract."""

    name: str
    description: str
    input_schema: Mapping[str, Any]
    handler: Callable[[Mapping[str, Any]], Any]


class ToolRegistry:
    """Small explicit registry; unknown tools and missing inputs fail loudly."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if not spec.name.strip():
            raise ValueError("tool name must be non-empty")
        if spec.name in self._tools:
            raise ValueError(f"tool already registered: {spec.name}")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        if name not in self._tools:
            raise KeyError(f"unknown harness tool: {name}")
        return self._tools[name]

    def names(self) -> Tuple[str, ...]:
        return tuple(self._tools)

    def specs(self) -> Tuple[Dict[str, Any], ...]:
        return tuple(
            {
                "name": spec.name,
                "description": spec.description,
                "input_schema": spec.input_schema,
            }
            for spec in self._tools.values()
        )

    def execute(self, name: str, arguments: Mapping[str, Any]) -> Any:
        spec = self.get(name)
        required = spec.input_schema.get("required", ())
        missing = [key for key in required if key not in arguments]
        if missing:
            raise ValueError(
                f"tool {name} missing required argument(s): {', '.join(missing)}"
            )
        return spec.handler(arguments)


class _EventLog:
    """Append-only JSONL event log for one harness run."""

    def __init__(self, path: Path, clock: Callable[[], datetime]) -> None:
        self.path = path
        self._clock = clock
        self._seq = 1
        self.path.touch(exist_ok=False)

    def append(self, event_type: str, data: Mapping[str, Any]) -> None:
        record = {
            "seq": self._seq,
            "type": event_type,
            "at": self._clock().isoformat(),
            "data": data,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
                + "\n"
            )
            handle.flush()
        self._seq += 1


def _summarize_scan(result: Any) -> Dict[str, Any]:
    findings = list(getattr(result, "findings", None) or [])
    by_severity: Dict[str, int] = {}
    for finding in findings:
        severity = (
            finding.get("severity")
            if isinstance(finding, Mapping)
            else getattr(finding, "severity", None)
        )
        if hasattr(severity, "value"):
            severity = severity.value
        key = str(severity) if severity is not None else "unknown"
        by_severity[key] = by_severity.get(key, 0) + 1
    status = getattr(result, "status", None)
    if hasattr(status, "value"):
        status = status.value
    return {
        "scan_status": str(status) if status is not None else "unknown",
        "findings": len(findings),
        "by_severity": by_severity,
    }


@dataclass(frozen=True)
class HarnessRun:
    """Returned after a scan tool call has been journaled."""

    run_id: str
    artifact_dir: Path
    result: Any
    manifest: Mapping[str, Any]


class HarnessRunner:
    """Run a HOS-LS scan as a journaled harness session.

    ``config`` and ``scanner`` follow the existing scan path; tests and
    callers may inject a scanner with a ``scan_sync(target)`` method to avoid
    model/tool setup. No configuration (and therefore no API key) is copied
    into harness artifacts.
    """

    def __init__(
        self,
        artifact_root: Path = DEFAULT_ARTIFACT_ROOT,
        *,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = default_run_id,
    ) -> None:
        self.artifact_root = Path(artifact_root)
        self._clock = clock
        self._id_factory = id_factory

    @staticmethod
    def _registry_for(scanner: Any) -> ToolRegistry:
        registry = ToolRegistry()

        def security_scan(arguments: Mapping[str, Any]) -> Any:
            return scanner.scan_sync(arguments["target"])

        registry.register(
            ToolSpec(
                name="security_scan",
                description="Run the existing HOS-LS scanner against a local target.",
                input_schema={
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                    "required": ["target"],
                    "additionalProperties": False,
                },
                handler=security_scan,
            )
        )
        return registry

    def run_scan(
        self,
        target: Any,
        config: Any = None,
        *,
        scanner: Any = None,
    ) -> HarnessRun:
        target_path = Path(target)
        if not target_path.exists():
            raise FileNotFoundError(f"scan target does not exist: {target_path}")

        run_id = self._id_factory()
        if not run_id or Path(run_id).name != run_id or run_id in {".", ".."}:
            raise ValueError("run_id must be a simple non-empty directory name")

        if scanner is None:
            if config is None:
                raise ValueError("config is required when scanner is not provided")
            from src.core.scanner import SecurityScanner

            scanner = SecurityScanner(config)

        registry = self._registry_for(scanner)
        run_dir = self.artifact_root / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        events = _EventLog(run_dir / "events.jsonl", self._clock)
        resolved_target = str(target_path.resolve())
        created_at = self._clock().isoformat()
        manifest: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "mode": "harness",
            "profile": "scan",
            "status": "running",
            "target": resolved_target,
            "created_at": created_at,
            "finished_at": None,
            "tools": [spec["name"] for spec in registry.specs()],
            "artifacts": {"events": "events.jsonl", "result": "result.json"},
            "summary": {},
        }
        _write_json(run_dir / "manifest.json", manifest)
        events.append(
            "run.started",
            {
                "run_id": run_id,
                "mode": "harness",
                "profile": "scan",
                "target": resolved_target,
                "tools": manifest["tools"],
            },
        )

        call_id = uuid4().hex
        tool_name = "security_scan"
        events.append(
            "tool.call",
            {"call_id": call_id, "name": tool_name, "arguments": {"target": resolved_target}},
        )
        try:
            result = registry.execute(tool_name, {"target": resolved_target})
        except Exception as exc:
            error = {"type": type(exc).__name__, "message": str(exc)}
            events.append(
                "tool.error", {"call_id": call_id, "name": tool_name, "error": error}
            )
            events.append("run.failed", {"run_id": run_id, "error": error})
            manifest["status"] = "failed"
            manifest["finished_at"] = self._clock().isoformat()
            manifest["error"] = error
            _write_json(run_dir / "manifest.json", manifest)
            raise

        result_payload = result.to_dict() if hasattr(result, "to_dict") else result
        if not isinstance(result_payload, Mapping):
            result_payload = {"result": result_payload}
        result_path = run_dir / "result.json"
        _write_json(result_path, result_payload)
        summary = _summarize_scan(result)
        events.append(
            "tool.result",
            {
                "call_id": call_id,
                "name": tool_name,
                "ok": True,
                "summary": summary,
                "result_file": "result.json",
            },
        )
        events.append(
            "run.completed", {"run_id": run_id, "status": "completed", "summary": summary}
        )
        manifest["status"] = "completed"
        manifest["finished_at"] = self._clock().isoformat()
        manifest["summary"] = summary
        manifest["artifact_hashes"] = {
            "events.jsonl": sha256(events.path.read_bytes()).hexdigest(),
            "result.json": sha256(result_path.read_bytes()).hexdigest(),
        }
        _write_json(run_dir / "manifest.json", manifest)
        return HarnessRun(
            run_id=run_id,
            artifact_dir=run_dir,
            result=result,
            manifest=manifest,
        )
