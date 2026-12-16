"""Regression tests for scan CLI config wiring (functional-test fixes)."""

from __future__ import annotations

import unittest

from src.cli.commands.scan_cmd import _apply_scan_args
from src.core.config import ConfigManager


class ScanArgsTests(unittest.TestCase):
    def test_scan_config_exposes_cli_control_fields(self):
        config = ConfigManager.load()
        _apply_scan_args(
            config,
            {
                "output": "artifacts/sample.html",
                "ruleset": "default",
                "static_only": True,
                "skip_data_update": True,
                "index_status": True,
                "explain": True,
                "ask": "what changed?",
                "focus": "src",
                "generate_poc": True,
                "run_poc": True,
                "poc_only": True,
                "scan_ports": True,
                "ports_only": True,
            },
        )
        self.assertTrue(config.scan.static_only)
        self.assertTrue(config.scan.skip_data_update)
        self.assertTrue(config.scan.index_status)
        self.assertTrue(config.scan.explain)
        self.assertEqual(config.scan.ask, "what changed?")
        self.assertEqual(config.scan.focus, "src")
        self.assertEqual(config.scan.ruleset, "default")
        self.assertEqual(config.report.output, "artifacts/sample.html")

    def test_analyze_files_import_uses_existing_token_tracker(self):
        # Import regression: this module previously imported get_token_tracker
        # from src.ai.client, which does not define it.
        import src.core.analyze_files as analyze_files

        self.assertTrue(callable(analyze_files.get_token_tracker))


if __name__ == "__main__":
    unittest.main()
