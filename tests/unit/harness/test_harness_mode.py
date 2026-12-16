"""Stdlib-only checks for the optional harness mode (no model/API needed)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from src.harness import HarnessRunner, ToolRegistry, ToolSpec


class _Severity(Enum):
    HIGH = "high"
    LOW = "low"


@dataclass
class _FakeResult:
    status: str
    findings: list

    def to_dict(self):
        return {
            "status": self.status,
            "findings": [{"severity": "high"}],
            "metadata": {"source_path": Path("sample.py")},
        }


class _FakeScanner:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def scan_sync(self, target):
        self.calls.append(target)
        if self.error is not None:
            raise self.error
        return self.result


class HarnessRunnerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.target = self.tmp / "target"
        self.target.mkdir()
        self.root = self.tmp / "runs"

    def tearDown(self):
        self._tmp.cleanup()

    def _runner(self, run_id="run-test"):
        return HarnessRunner(
            self.root,
            clock=lambda: datetime(2026, 12, 16, 2, 0, tzinfo=timezone.utc),
            id_factory=lambda: run_id,
        )

    def test_completed_run_records_events_manifest_hashes_and_no_secrets(self):
        result = _FakeResult(
            status="completed",
            findings=[
                SimpleNamespace(severity=_Severity.HIGH),
                SimpleNamespace(severity=_Severity.LOW),
            ],
        )
        scanner = _FakeScanner(result=result)
        run = self._runner().run_scan(
            self.target,
            config=SimpleNamespace(api_key="sk-secret-must-not-leak"),
            scanner=scanner,
        )

        self.assertIs(run.result, result)
        self.assertEqual(scanner.calls, [str(self.target.resolve())])
        self.assertEqual(run.run_id, "run-test")

        manifest = json.loads((run.artifact_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "completed")
        self.assertEqual(manifest["mode"], "harness")
        self.assertEqual(manifest["profile"], "scan")
        self.assertEqual(manifest["tools"], ["security_scan"])
        self.assertEqual(
            manifest["summary"],
            {
                "scan_status": "completed",
                "findings": 2,
                "by_severity": {"high": 1, "low": 1},
            },
        )
        for name in ("events.jsonl", "result.json"):
            actual = sha256((run.artifact_dir / name).read_bytes()).hexdigest()
            self.assertEqual(manifest["artifact_hashes"][name], actual)

        events = [
            json.loads(line)
            for line in (run.artifact_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual([event["seq"] for event in events], [1, 2, 3, 4])
        self.assertEqual(
            [event["type"] for event in events],
            ["run.started", "tool.call", "tool.result", "run.completed"],
        )
        self.assertEqual(events[1]["data"]["arguments"]["target"], str(self.target.resolve()))

        payload = json.loads((run.artifact_dir / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["metadata"]["source_path"], "sample.py")
        for name in ("manifest.json", "events.jsonl", "result.json"):
            text = (run.artifact_dir / name).read_text(encoding="utf-8")
            self.assertNotIn("sk-secret-must-not-leak", text)

    def test_failed_tool_writes_failure_artifacts_and_reraises(self):
        scanner = _FakeScanner(error=RuntimeError("boom"))

        with self.assertRaisesRegex(RuntimeError, "boom"):
            self._runner("run-failed").run_scan(self.target, scanner=scanner)

        run_dir = self.root / "run-failed"
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "failed")
        self.assertEqual(manifest["error"], {"type": "RuntimeError", "message": "boom"})
        self.assertFalse((run_dir / "result.json").exists())
        events = [
            json.loads(line)
            for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [event["type"] for event in events],
            ["run.started", "tool.call", "tool.error", "run.failed"],
        )

    def test_missing_target_fails_before_creating_artifacts(self):
        with self.assertRaises(FileNotFoundError):
            self._runner().run_scan(self.tmp / "missing", scanner=_FakeScanner(_FakeResult("completed", [])))
        self.assertFalse(self.root.exists())

    def test_invalid_run_id_cannot_escape_artifact_root(self):
        with self.assertRaises(ValueError):
            self._runner("../escape").run_scan(self.target, scanner=_FakeScanner(_FakeResult("completed", [])))
        self.assertFalse(self.root.exists())


class ToolRegistryTests(unittest.TestCase):
    def test_registry_validates_contracts(self):
        registry = ToolRegistry()
        spec = ToolSpec(
            name="echo",
            description="echo a value",
            input_schema={
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "required": ["value"],
            },
            handler=lambda arguments: arguments["value"],
        )
        registry.register(spec)

        self.assertEqual(registry.names(), ("echo",))
        self.assertEqual(registry.specs()[0]["input_schema"]["required"], ["value"])
        self.assertEqual(registry.execute("echo", {"value": "ok"}), "ok")
        with self.assertRaises(ValueError):
            registry.execute("echo", {})
        with self.assertRaises(KeyError):
            registry.execute("missing", {})
        with self.assertRaises(ValueError):
            registry.register(spec)


if __name__ == "__main__":
    unittest.main()
