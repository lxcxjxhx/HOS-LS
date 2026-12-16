"""Stdlib-only checks for read-only harness discovery/inspection (H2b)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.harness import (
    HarnessRunner,
    builtin_tool_specs,
    inspect_run,
)


@dataclass
class _FakeResult:
    status: str
    findings: list

    def to_dict(self):
        return {"status": self.status, "findings": self.findings}


class _FakeScanner:
    def __init__(self, outcome):
        self.outcome = outcome
        self.calls = 0

    def scan_sync(self, target):
        self.calls += 1
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class HarnessInspectTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.target = self.tmp / "target"
        self.target.mkdir()
        self.root = self.tmp / "runs"
        self.runner = HarnessRunner(
            self.root,
            clock=lambda: datetime(2026, 12, 16, 4, 0, tzinfo=timezone.utc),
            id_factory=lambda: "run-inspect",
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_builtin_tool_specs_are_fresh_and_describe_security_scan(self):
        first = builtin_tool_specs()
        second = builtin_tool_specs()

        self.assertEqual([spec["name"] for spec in first], ["security_scan"])
        schema = first[0]["input_schema"]
        self.assertEqual(schema["required"], ["target"])
        self.assertIs(schema["additionalProperties"], False)
        self.assertIsNot(first[0]["input_schema"], second[0]["input_schema"])
        first[0]["input_schema"]["required"].append("mutated")
        self.assertEqual(second[0]["input_schema"]["required"], ["target"])

    def test_inspect_completed_run_is_read_only(self):
        scanner = _FakeScanner(_FakeResult("completed", [{"severity": "high"}]))
        run = self.runner.run_scan(self.target, scanner=scanner)
        before = {
            name: (run.artifact_dir / name).read_bytes()
            for name in ("events.jsonl", "manifest.json", "result.json")
        }

        info = self.runner.inspect("run-inspect")

        self.assertEqual(info["run_id"], "run-inspect")
        self.assertEqual(info["status"], "completed")
        self.assertEqual(info["target"], str(self.target.resolve()))
        self.assertEqual(info["tools"], ["security_scan"])
        self.assertEqual(info["summary"]["findings"], 1)
        self.assertEqual(info["manifest"]["status"], "completed")
        self.assertEqual(scanner.calls, 1)
        for name, payload in before.items():
            self.assertEqual((run.artifact_dir / name).read_bytes(), payload)

    def test_inspect_failed_run_reports_error(self):
        scanner = _FakeScanner(RuntimeError("boom"))
        with self.assertRaisesRegex(RuntimeError, "boom"):
            self.runner.run_scan(self.target, scanner=scanner)

        info = inspect_run(self.root / "run-inspect")

        self.assertEqual(info["status"], "failed")
        self.assertEqual(info["error"], {"type": "RuntimeError", "message": "boom"})
        self.assertEqual(info["manifest"]["status"], "failed")

    def test_inspect_missing_or_invalid_run_fails(self):
        with self.assertRaises(FileNotFoundError):
            self.runner.inspect("missing")
        with self.assertRaises(ValueError):
            self.runner.inspect("../escape")

    def test_inspect_output_is_json_serializable(self):
        scanner = _FakeScanner(_FakeResult("completed", [{"id": 1}]))
        self.runner.run_scan(self.target, scanner=scanner)

        encoded = json.dumps(self.runner.inspect("run-inspect"), ensure_ascii=False)
        self.assertIn('"status": "completed"', encoded)


if __name__ == "__main__":
    unittest.main()
