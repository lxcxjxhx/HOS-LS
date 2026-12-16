"""Opt-in harness mode for HOS-LS scans.

This is a thin, dependency-free orchestration layer around the existing
``SecurityScanner``. Legacy ``scan`` stays the default path; ``--harness``
opts into explicit tool contracts, an append-only JSONL session log, and
per-run artifacts (manifest + result) under ``.hos-ls/harness``.

H2 adds event replay and safe resume: completed runs are returned without
re-invoking the scanner, interrupted/failed tool calls are retried with a new
attempt in the append-only log, and a crash between ``tool.result`` and
``run.completed`` is finalized from the stored result.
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
_SECURITY_SCAN_DESCRIPTION = "Run the existing HOS-LS scanner against a local target."


def _security_scan_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
        "additionalProperties": False,
    }


def builtin_tool_specs() -> Tuple[Dict[str, Any], ...]:
    """Return fresh JSON-Schema-like contracts for built-in harness tools."""

    return (
        {
            "name": "security_scan",
            "description": _SECURITY_SCAN_DESCRIPTION,
            "input_schema": _security_scan_schema(),
        },
    )


class HarnessArtifactError(RuntimeError):
    """Raised when persisted harness artifacts are missing or inconsistent."""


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


def _validate_run_id(run_id: str) -> None:
    if not run_id or Path(run_id).name != run_id or run_id in {".", ".."}:
        raise ValueError("run_id must be a simple non-empty directory name")


def _read_json_object(path: Path, label: str) -> Mapping[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HarnessArtifactError(f"cannot read {label}: {exc}") from exc
    if not isinstance(data, Mapping):
        raise HarnessArtifactError(f"{label} must be a JSON object")
    return data


def _verify_hashes(run_dir: Path, manifest: Mapping[str, Any]) -> None:
    recorded = manifest.get("artifact_hashes")
    if not isinstance(recorded, Mapping):
        return
    for name in ("events.jsonl", "result.json"):
        expected = recorded.get(name)
        if expected is None:
            continue
        path = run_dir / name
        if not path.is_file():
            raise HarnessArtifactError(f"artifact missing: {name}")
        actual = sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise HarnessArtifactError(f"artifact hash mismatch: {name}")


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
        if spec.input_schema.get("additionalProperties") is False:
            properties = spec.input_schema.get("properties", {}) or {}
            unexpected = sorted(str(key) for key in arguments if key not in properties)
            if unexpected:
                raise ValueError(
                    f"tool {name} received unexpected argument(s): {', '.join(unexpected)}"
                )
        return spec.handler(arguments)


class _EventLog:
    """Append-only JSONL event log for one harness run."""

    def __init__(
        self,
        path: Path,
        clock: Callable[[], datetime],
        *,
        start_seq: int = 1,
        create: bool = True,
    ) -> None:
        self.path = path
        self._clock = clock
        self._seq = start_seq
        if create:
            self.path.touch(exist_ok=False)
        elif not self.path.is_file():
            raise FileNotFoundError(f"event log does not exist: {self.path}")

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


@dataclass(frozen=True)
class HarnessState:
    """State reconstructed from one append-only ``events.jsonl`` file."""

    run_id: str
    target: str
    tools: Tuple[str, ...]
    status: str
    summary: Mapping[str, Any]
    error: Optional[Mapping[str, Any]]
    events_count: int
    attempt: int
    call_id: Optional[str]
    tool_name: Optional[str]
    tool_arguments: Mapping[str, Any]
    result_file: Optional[str]
    created_at: Optional[str]


def replay_run(artifact_dir: Any) -> HarnessState:
    """Reconstruct run state from events without executing any tool.

    ``status`` is one of ``completed``, ``failed``, ``interrupted``, or
    ``result_pending_completion`` (tool result persisted, final event missing).
    """

    events_path = Path(artifact_dir) / "events.jsonl"
    if not events_path.is_file():
        raise FileNotFoundError(f"event log does not exist: {events_path}")

    run_id = ""
    target = ""
    tools: Tuple[str, ...] = ()
    created_at: Optional[str] = None
    status = "running"
    summary: Dict[str, Any] = {}
    error: Optional[Mapping[str, Any]] = None
    last_call: Optional[Dict[str, Any]] = None
    event_count = 0
    started = False

    with events_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError as exc:
                raise HarnessArtifactError(
                    f"invalid JSON in events.jsonl line {line_number}: {exc}"
                ) from exc
            if not isinstance(record, Mapping):
                raise HarnessArtifactError(
                    f"event line {line_number} must be a JSON object"
                )
            expected_seq = event_count + 1
            if record.get("seq") != expected_seq:
                raise HarnessArtifactError(
                    f"non-contiguous event sequence at line {line_number}: "
                    f"expected {expected_seq}, got {record.get('seq')!r}"
                )
            event_type = record.get("type")
            data = record.get("data")
            if not isinstance(data, Mapping):
                raise HarnessArtifactError(
                    f"event line {line_number} has no object data"
                )
            if event_count == 0:
                if event_type != "run.started":
                    raise HarnessArtifactError("first event must be run.started")
                run_id = str(data.get("run_id", ""))
                target = str(data.get("target", ""))
                tools = tuple(str(name) for name in data.get("tools", ()) or ())
                created_at = record.get("at")
                started = True
            elif event_type == "run.started":
                raise HarnessArtifactError("run.started appeared more than once")
            elif event_type == "tool.call":
                last_call = {
                    "call_id": data.get("call_id"),
                    "name": data.get("name"),
                    "arguments": dict(data.get("arguments") or {}),
                    "attempt": int(data.get("attempt", 1)),
                    "state": "pending",
                    "summary": {},
                    "result_file": None,
                    "error": None,
                }
                status = "running"
                error = None
            elif event_type in ("tool.result", "tool.error"):
                if last_call is None or data.get("call_id") != last_call["call_id"]:
                    raise HarnessArtifactError(
                        f"{event_type} does not match the latest tool.call"
                    )
                if event_type == "tool.result":
                    last_call["state"] = "result"
                    last_call["summary"] = dict(data.get("summary") or {})
                    last_call["result_file"] = data.get("result_file")
                    status = "result_pending_completion"
                    error = None
                else:
                    last_call["state"] = "error"
                    last_call["error"] = dict(data.get("error") or {})
                    error = last_call["error"]
                    status = "failed"
            elif event_type == "run.failed":
                status = "failed"
                error = dict(data.get("error") or error or {})
            elif event_type == "run.completed":
                status = "completed"
                summary = dict(
                    data.get("summary")
                    or (last_call or {}).get("summary")
                    or {}
                )
                error = None
            elif event_type == "run.resumed":
                status = "running"
                error = None
            event_count += 1

    if not started:
        raise HarnessArtifactError("events.jsonl contains no run.started event")

    if status == "running":
        if last_call is None:
            last_call = {
                "call_id": None,
                "name": tools[0] if tools else "security_scan",
                "arguments": {"target": target},
                "attempt": 0,
                "state": "pending",
                "summary": {},
                "result_file": None,
                "error": None,
            }
            status = "interrupted"
        elif last_call["state"] == "result":
            status = "result_pending_completion"
        elif last_call["state"] in ("pending", "error"):
            status = "interrupted" if last_call["state"] == "pending" else "failed"
    elif status == "completed" and not summary:
        summary = dict((last_call or {}).get("summary") or {})

    return HarnessState(
        run_id=run_id,
        target=target,
        tools=tools,
        status=status,
        summary=summary,
        error=error,
        events_count=event_count,
        attempt=int((last_call or {}).get("attempt", 0)),
        call_id=(last_call or {}).get("call_id"),
        tool_name=(last_call or {}).get("name"),
        tool_arguments=dict((last_call or {}).get("arguments") or {}),
        result_file=(last_call or {}).get("result_file"),
        created_at=created_at,
    )


def inspect_run(artifact_dir: Any) -> Dict[str, Any]:
    """Read-only, JSON-serializable view of replay state plus manifest."""

    run_dir = Path(artifact_dir)
    state = replay_run(run_dir)
    manifest = None
    manifest_path = run_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = dict(_read_json_object(manifest_path, "manifest.json"))
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": state.run_id,
        "status": state.status,
        "target": state.target,
        "tools": list(state.tools),
        "events_count": state.events_count,
        "attempt": state.attempt,
        "summary": dict(state.summary),
        "error": dict(state.error) if state.error else None,
        "created_at": state.created_at,
        "result_file": state.result_file,
        "artifact_dir": str(run_dir),
        "manifest": manifest,
    }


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
class StoredScanResult:
    """Read-only scan result restored from ``result.json`` on resume."""

    payload: Mapping[str, Any]

    @property
    def findings(self) -> Any:
        findings = self.payload.get("findings", [])
        return findings if isinstance(findings, list) else []

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.payload)


@dataclass(frozen=True)
class HarnessRun:
    """Returned after a scan tool call has been journaled."""

    run_id: str
    artifact_dir: Path
    result: Any
    manifest: Mapping[str, Any]
    resumed: bool = False


def _manifest_base(
    run_id: str,
    target: str,
    tools: Tuple[str, ...],
    created_at: str,
) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "mode": "harness",
        "profile": "scan",
        "status": "running",
        "target": target,
        "created_at": created_at,
        "finished_at": None,
        "tools": list(tools),
        "artifacts": {"events": "events.jsonl", "result": "result.json"},
        "summary": {},
    }


class HarnessRunner:
    """Run or resume a HOS-LS scan as a journaled harness session.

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
                description=_SECURITY_SCAN_DESCRIPTION,
                input_schema=_security_scan_schema(),
                handler=security_scan,
            )
        )
        return registry

    def inspect(self, run_id: str) -> Dict[str, Any]:
        """Read-only inspection of one run under this runner's artifact root."""

        _validate_run_id(run_id)
        run_dir = self.artifact_root / run_id
        if not run_dir.is_dir():
            raise FileNotFoundError(f"harness run does not exist: {run_dir}")
        return inspect_run(run_dir)

    def _manifest_for_resume(
        self,
        run_dir: Path,
        state: HarnessState,
    ) -> Dict[str, Any]:
        manifest_path = run_dir / "manifest.json"
        if manifest_path.exists():
            manifest = dict(_read_json_object(manifest_path, "manifest.json"))
        else:
            manifest = _manifest_base(
                state.run_id,
                state.target,
                state.tools,
                state.created_at or self._clock().isoformat(),
            )
        manifest.setdefault("schema_version", SCHEMA_VERSION)
        manifest.setdefault("run_id", state.run_id)
        manifest.setdefault("mode", "harness")
        manifest.setdefault("profile", "scan")
        manifest.setdefault("target", state.target)
        manifest.setdefault("tools", list(state.tools))
        manifest.setdefault("artifacts", {"events": "events.jsonl", "result": "result.json"})
        manifest.setdefault("summary", {})
        manifest.setdefault("created_at", state.created_at or self._clock().isoformat())
        return manifest

    def _load_stored_result(self, run_dir: Path) -> StoredScanResult:
        result_path = run_dir / "result.json"
        if not result_path.is_file():
            raise HarnessArtifactError("result.json is missing")
        return StoredScanResult(_read_json_object(result_path, "result.json"))

    def _write_success(
        self,
        run_dir: Path,
        manifest: Dict[str, Any],
        events: _EventLog,
        *,
        call_id: str,
        tool_name: str,
        attempt: int,
        result: Any,
        summary: Mapping[str, Any],
        emit_tool_result: bool = True,
        resumed: bool = False,
    ) -> HarnessRun:
        result_payload = result.to_dict() if hasattr(result, "to_dict") else result
        if not isinstance(result_payload, Mapping):
            result_payload = {"result": result_payload}
        result_path = run_dir / "result.json"
        _write_json(result_path, result_payload)
        if emit_tool_result:
            events.append(
                "tool.result",
                {
                    "call_id": call_id,
                    "name": tool_name,
                    "attempt": attempt,
                    "ok": True,
                    "summary": summary,
                    "result_file": "result.json",
                },
            )
        events.append(
            "run.completed", {"run_id": manifest["run_id"], "status": "completed", "summary": summary}
        )
        manifest["status"] = "completed"
        manifest["finished_at"] = self._clock().isoformat()
        manifest["summary"] = dict(summary)
        manifest["artifact_hashes"] = {
            "events.jsonl": sha256(events.path.read_bytes()).hexdigest(),
            "result.json": sha256(result_path.read_bytes()).hexdigest(),
        }
        _write_json(run_dir / "manifest.json", manifest)
        return HarnessRun(
            run_id=str(manifest["run_id"]),
            artifact_dir=run_dir,
            result=result,
            manifest=manifest,
            resumed=resumed,
        )

    def _write_failure(
        self,
        run_dir: Path,
        manifest: Dict[str, Any],
        events: _EventLog,
        *,
        call_id: str,
        tool_name: str,
        error: Mapping[str, Any],
    ) -> None:
        events.append(
            "tool.error",
            {"call_id": call_id, "name": tool_name, "error": dict(error)},
        )
        events.append("run.failed", {"run_id": manifest["run_id"], "error": dict(error)})
        manifest["status"] = "failed"
        manifest["finished_at"] = self._clock().isoformat()
        manifest["error"] = dict(error)
        _write_json(run_dir / "manifest.json", manifest)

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
        _validate_run_id(run_id)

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
        manifest = _manifest_base(run_id, resolved_target, registry.names(), created_at)
        _write_json(run_dir / "manifest.json", manifest)
        events.append(
            "run.started",
            {
                "run_id": run_id,
                "mode": "harness",
                "profile": "scan",
                "target": resolved_target,
                "tools": list(registry.names()),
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
            self._write_failure(
                run_dir,
                manifest,
                events,
                call_id=call_id,
                tool_name=tool_name,
                error={"type": type(exc).__name__, "message": str(exc)},
            )
            raise

        return self._write_success(
            run_dir,
            manifest,
            events,
            call_id=call_id,
            tool_name=tool_name,
            attempt=1,
            result=result,
            summary=_summarize_scan(result),
        )

    def resume_scan(
        self,
        run_id: str,
        config: Any = None,
        *,
        scanner: Any = None,
    ) -> HarnessRun:
        """Resume an interrupted/failed run, or return a completed run as-is.

        Completed runs are not rewritten and never re-invoke the scanner.
        Pending tool results are finalized from ``result.json``. Interrupted
        or failed tool calls are retried with ``attempt + 1`` appended to the
        event log.
        """

        _validate_run_id(run_id)
        run_dir = self.artifact_root / run_id
        if not run_dir.is_dir():
            raise FileNotFoundError(f"harness run does not exist: {run_dir}")
        state = replay_run(run_dir)
        if state.run_id != run_id:
            raise HarnessArtifactError(
                f"run_id mismatch: directory={run_id!r}, events={state.run_id!r}"
            )
        manifest = self._manifest_for_resume(run_dir, state)

        if state.status == "completed":
            _verify_hashes(run_dir, manifest)
            stored = self._load_stored_result(run_dir)
            if not (run_dir / "manifest.json").exists():
                manifest["status"] = "completed"
                manifest["summary"] = dict(state.summary)
                manifest["finished_at"] = self._clock().isoformat()
                manifest["artifact_hashes"] = {
                    "events.jsonl": sha256((run_dir / "events.jsonl").read_bytes()).hexdigest(),
                    "result.json": sha256((run_dir / "result.json").read_bytes()).hexdigest(),
                }
                _write_json(run_dir / "manifest.json", manifest)
            return HarnessRun(
                run_id=run_id,
                artifact_dir=run_dir,
                result=stored,
                manifest=manifest,
                resumed=True,
            )

        events = _EventLog(
            run_dir / "events.jsonl",
            self._clock,
            start_seq=state.events_count + 1,
            create=False,
        )
        tool_name = state.tool_name or "security_scan"
        attempt = state.attempt

        if state.status == "result_pending_completion":
            stored = self._load_stored_result(run_dir)
            events.append(
                "run.resumed",
                {
                    "run_id": run_id,
                    "previous_status": state.status,
                    "attempt": attempt,
                },
            )
            manifest["status"] = "running"
            _write_json(run_dir / "manifest.json", manifest)
            return self._write_success(
                run_dir,
                manifest,
                events,
                call_id=state.call_id or uuid4().hex,
                tool_name=tool_name,
                attempt=attempt,
                result=stored,
                summary=state.summary or _summarize_scan(stored),
                emit_tool_result=False,
                resumed=True,
            )

        if scanner is None:
            if config is None:
                raise ValueError("config is required when scanner is not provided")
            from src.core.scanner import SecurityScanner

            scanner = SecurityScanner(config)
        registry = self._registry_for(scanner)
        if tool_name not in registry.names():
            raise HarnessArtifactError(f"recorded tool not available: {tool_name}")
        tool_arguments = dict(state.tool_arguments) or {"target": state.target}
        if not Path(state.target).exists():
            raise FileNotFoundError(f"scan target does not exist: {state.target}")

        call_id = state.call_id or uuid4().hex
        attempt += 1
        events.append(
            "run.resumed",
            {
                "run_id": run_id,
                "previous_status": state.status,
                "attempt": attempt,
            },
        )
        events.append(
            "tool.call",
            {
                "call_id": call_id,
                "name": tool_name,
                "arguments": tool_arguments,
                "attempt": attempt,
            },
        )
        manifest["status"] = "running"
        manifest.pop("error", None)
        _write_json(run_dir / "manifest.json", manifest)
        try:
            result = registry.execute(tool_name, tool_arguments)
        except Exception as exc:
            self._write_failure(
                run_dir,
                manifest,
                events,
                call_id=call_id,
                tool_name=tool_name,
                error={"type": type(exc).__name__, "message": str(exc)},
            )
            raise
        return self._write_success(
            run_dir,
            manifest,
            events,
            call_id=call_id,
            tool_name=tool_name,
            attempt=attempt,
            result=result,
            summary=_summarize_scan(result),
            resumed=True,
        )
