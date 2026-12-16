"""Regression test: a safe query must not suppress the entire SQL rule file."""

from __future__ import annotations

from pathlib import Path
import unittest

from src.rules.builtin.injection.sql_injection import SQLInjectionRule

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "fixtures"
    / "vulnerable_code"
    / "sql_injection.py"
)


class SQLInjectionRuleMixedFileTests(unittest.TestCase):
    def test_unsafe_query_is_reported_when_safe_query_exists(self):
        results = SQLInjectionRule().check(FIXTURE)

        self.assertTrue(results, "safe parameterized query suppressed the whole file")
        self.assertTrue(
            any("ORM raw()" in result.message for result in results),
            "raw SQL injection was not detected",
        )
        self.assertTrue(
            all("cursor.execute" in result.code_snippet or "objects.raw" in result.code_snippet
                for result in results)
        )


if __name__ == "__main__":
    unittest.main()
