"""Stdlib-only tests for harness target policy and tool argument strictness."""

from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from src.harness import (
    ENV_ALLOWED_ROOTS,
    ToolRegistry,
    ToolSpec,
    allowed_roots_from_env,
    resolve_target_within_roots,
)
from src.harness.mcp_server import McpHarnessServer


class TargetPolicyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name).resolve()
        self.allowed = self.tmp / "allowed"
        self.outside = self.tmp / "outside"
        self.allowed.mkdir()
        self.outside.mkdir()
        self.inside_target = self.allowed / "target"
        self.inside_target.mkdir()
        self.outside_target = self.outside / "target"
        self.outside_target.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_env_parsing(self):
        raw = os.pathsep.join([str(self.allowed), "", str(self.outside)])
        roots = allowed_roots_from_env(raw)

        self.assertEqual(roots, (self.allowed, self.outside))
        self.assertEqual(allowed_roots_from_env(""), ())
        original = os.environ.pop(ENV_ALLOWED_ROOTS, None)
        try:
            self.assertEqual(allowed_roots_from_env(), ())
            os.environ[ENV_ALLOWED_ROOTS] = str(self.allowed)
            self.assertEqual(allowed_roots_from_env(), (self.allowed,))
        finally:
            if original is not None:
                os.environ[ENV_ALLOWED_ROOTS] = original

    def test_inside_allowed_root_and_unrestricted_mode(self):
        self.assertEqual(
            resolve_target_within_roots(str(self.inside_target), (self.allowed,)),
            self.inside_target,
        )
        self.assertEqual(
            resolve_target_within_roots(str(self.outside_target), ()),
            self.outside_target,
        )

    def test_outside_and_traversal_targets_are_rejected(self):
        with self.assertRaisesRegex(PermissionError, "outside allowed roots"):
            resolve_target_within_roots(str(self.outside_target), (self.allowed,))
        traversal = str(self.allowed / ".." / "outside" / "target")
        with self.assertRaisesRegex(PermissionError, "outside allowed roots"):
            resolve_target_within_roots(traversal, (self.allowed,))

    def test_mcp_server_enforces_allowed_roots_before_handler(self):
        calls = []

        def handler(target):
            calls.append(target)
            return SimpleNamespace(run_id="run-ok", artifact_dir=".", manifest={"summary": {}})

        server = McpHarnessServer(scan_handler=handler, allowed_roots=(self.allowed,))

        denied = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {"target": str(self.outside_target)}},
            }
        )
        self.assertTrue(denied["result"]["isError"])
        self.assertIn("outside allowed roots", denied["result"]["content"][0]["text"])
        self.assertEqual(calls, [])

        allowed = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "security_scan", "arguments": {"target": str(self.inside_target)}},
            }
        )
        self.assertFalse(allowed["result"]["isError"])
        self.assertEqual(calls, [str(self.inside_target)])

    def test_registry_rejects_unexpected_arguments_when_closed_schema(self):
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="closed",
                description="closed schema",
                input_schema={
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                    "required": ["target"],
                    "additionalProperties": False,
                },
                handler=lambda arguments: arguments["target"],
            )
        )
        with self.assertRaisesRegex(ValueError, "unexpected argument"):
            registry.execute("closed", {"target": ".", "shell": "whoami"})
        self.assertEqual(registry.execute("closed", {"target": "."}), ".")


if __name__ == "__main__":
    unittest.main()
