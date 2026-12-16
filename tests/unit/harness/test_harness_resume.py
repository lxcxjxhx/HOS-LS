"""Stdlib-only checks for harness replay/resume (no model/API needed)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.harness import (
    HarnessArtifactError,
    HarnessRunner,
    replay_run,
)


@dataclass
class _FakeResult:
    status: str
    findings: list

    def to_dict(self):
        return {"status": self.status, "findings": self.findings}


class _FlakyScanner:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def scan_sync(self, target):
        self.calls.append(target)
        outcome = self.outcomes[min(len(self.calls) - 1, len(self.outcomes) - 1)]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class _CrashClock:
    def __init__(self, crash_at):
        self.calls = 0
        self.crash_at = crash_at

    def __call__(self):
        self.calls += 1
        if self.calls == self.crash_at:
            raise RuntimeError("clock crashed")
        return datetime(2026, 12, 16, 3, 0, tzinfo=timezone.utc)


def _read_events(run_dir: Path):
    return [
        json.loads(line)
        for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]


class HarnessResumeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.target = self.tmp / "target"
        self.target.mkdir()
        self.root = self.tmp / "runs"
        self.marker = str(self.target.resolve())

    def tearDown(self):
        self._tmp.cleanup()

    def _runner(self, run_id="run-test", clock=None):
        return HarnessRunner(
            self.root,
            clock=clock or (lambda: datetime(2026, 12, 16, 3, 0, tzinfo=timezone.utc)),
            id_factory=lambda: run_id,
        )

    def test_completed_resume_is_read_only_and_does_not_reinvoke_scanner(self):
        scanner = _FlakyScanner([_FakeResult("completed", [{"id": 1}])])
        runner = self._runner("run-done")
        run = runner.run_scan(self.target, scanner=scanner)
        before = {
            name: (run.artifact_dir / name).read_bytes()
            for name in ("events.jsonl", "manifest.json", "result.json")
        }

        resumed = runner.resume_scan("run-done", scanner=scanner)

        self.assertTrue(resumed.resumed)
        self.assertEqual(len(scanner.calls), 1)
        self.assertEqual(list(resumed.result.findings), [{"id": 1}])
        self.assertEqual(resumed.result.payload["status"], "completed")
        for name, payload in before.items():
            self.assertEqual((run.artifact_dir / name).read_bytes(), payload)
        self.assertEqual(replay_run(run.artifact_dir).status, "completed")

    def test_failed_run_resume_retries_with_next_attempt(self):
        scanner = _FlakyScanner(
            [RuntimeError("boom"), _FakeResult("completed", [{"severity": "high"}])]
        )
        runner = self._runner("run-retry")
        with self.assertRaisesRegex(RuntimeError, "boom"):
            runner.run_scan(self.target, scanner=scanner)

        run_dir = self.root / "run-retry"
        failed_state = replay_run(run_dir)
        self.assertEqual(failed_state.status, "failed")
        self.assertEqual(failed_state.attempt, 1)

        resumed = runner.resume_scan("run-retry", scanner=scanner)

        self.assertTrue(resumed.resumed)
        self.assertEqual(len(scanner.calls), 2)
        events = _read_events(run_dir)
        self.assertEqual(
            [event["type"] for event in events],
            [
                "run.started",
                "tool.call",
                "tool.error",
                "run.failed",
                "run.resumed",
                "tool.call",
                "tool.result",
                "run.completed",
            ],
        )
        self.assertEqual([event["seq"] for event in events], list(range(1, 9)))
        retry_call = [event for event in events if event["type"] == "tool.call"][1]
        self.assertEqual(retry_call["data"]["attempt"], 2)
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "completed")
        self.assertEqual(manifest["summary"]["findings"], 1)
        self.assertEqual(replay_run(run_dir).status, "completed")

    def test_resume_finalizes_tool_result_without_rerunning_scanner(self):
        scanner = _FlakyScanner([_FakeResult("completed", [{"id": 1}])])
        crash_clock = _CrashClock(crash_at=5)
        with self.assertRaisesRegex(RuntimeError, "clock crashed"):
            self._runner("run-crash", clock=crash_clock).run_scan(self.target, scanner=scanner)

        run_dir = self.root / "run-crash"
        crashed_state = replay_run(run_dir)
        self.assertEqual(crashed_state.status, "result_pending_completion")
        self.assertTrue((run_dir / "result.json").is_file())

        resumed = self._runner("unused").resume_scan("run-crash", scanner=scanner)

        self.assertTrue(resumed.resumed)
        self.assertEqual(len(scanner.calls), 1)
        events = _read_events(run_dir)
        self.assertEqual(
            [event["type"] for event in events],
            ["run.started", "tool.call", "tool.result", "run.resumed", "run.completed"],
        )
        self.assertEqual(replay_run(run_dir).status, "completed")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "completed")

    def test_tampered_result_is_rejected_on_completed_resume(self):
        scanner = _FlakyScanner([_FakeResult("completed", [{"id": 1}])])
        runner = self._runner("run-tampered")
        runner.run_scan(self.target, scanner=scanner)
        (self.root / "run-tampered" / "result.json").write_text(
            '{"status": "tampered"}', encoding="utf-8"
        )

        with self.assertRaisesRegex(HarnessArtifactError, "hash mismatch"):
            runner.resume_scan("run-tampered", scanner=scanner)
        self.assertEqual(len(scanner.calls), 1)

    def test_completed_resume_rebuilds_missing_manifest_from_events(self):
        scanner = _FlakyScanner([_FakeResult("completed", [{"id": 1}])])
        runner = self._runner("run-no-manifest")
        run = runner.run_scan(self.target, scanner=scanner)
        (run.artifact_dir / "manifest.json").unlink()

        resumed = runner.resume_scan("run-no-manifest", scanner=scanner)

        self.assertTrue(resumed.resumed)
        self.assertTrue((run.artifact_dir / "manifest.json").exists())
        rebuilt = json.loads((run.artifact_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(rebuilt["status"], "completed")
        self.assertEqual(len(scanner.calls), 1)

    def test_replay_rejects_non_contiguous_sequence(self):
        run_dir = self.tmp / "bad-seq"
        run_dir.mkdir()
        records = [
            {
                "seq": 1,
                "type": "run.started",
                "at": "2026-12-16T03:00:00+00:00",
                "data": {"run_id": "bad-seq", "target": self.marker, "tools": ["security_scan"]},
            },
            {
                "seq": 3,
                "type": "tool.call",
                "at": "2026-12-16T03:00:00+00:00",
                "data": {"call_id": "c1", "name": "security_scan", "arguments": {"target": self.marker}},
            },
        ]
        (run_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(HarnessArtifactError, "non-contiguous"):
            replay_run(run_dir)

    def test_resume_missing_run_raises(self):
        with self.assertRaises(FileNotFoundError):
            self._runner().resume_scan("does-not-exist")


if __name__ == "__main__":
    unittest.main()
