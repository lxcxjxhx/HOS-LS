"""Regression guard for issue #69: no dead local-semantic stubs remain."""

from __future__ import annotations

from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parents[2] / "src"
FORBIDDEN_SYMBOLS = (
    "semantic_analyze",
    "local_semantic_analyzer",
    "local_analyzer",
    "scanner_analyze",
    "SemanticAnalysisPlugin",
)


class SemanticCleanupTests(unittest.TestCase):
    def test_orphan_modules_are_removed(self):
        self.assertFalse((SRC / "core" / "scanner_analyze.py").exists())
        self.assertFalse(
            (SRC / "plugins" / "builtin" / "semantic_analysis_plugin.py").exists()
        )

    def test_no_dead_semantic_symbols_remain_in_src(self):
        hits = []
        for path in SRC.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for symbol in FORBIDDEN_SYMBOLS:
                if symbol in text:
                    hits.append(f"{path.relative_to(SRC)}: {symbol}")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
