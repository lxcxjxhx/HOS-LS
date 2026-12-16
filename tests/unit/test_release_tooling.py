"""Stdlib-only checks for release code mapping and metadata validation."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.release import check_repository, release_code


def _write_release_fixture(root: Path, version: str = "1.2.3") -> str:
    code = release_code(version)
    (root / "pyproject.toml").write_text(
        f'[tool.poetry]\nname = "hos-ls"\nversion = "{version}"\n', encoding="utf-8"
    )
    (root / "src").mkdir()
    (root / "src" / "__init__.py").write_text(
        f'"""Version: {version}"""\n\n__version__ = "{version}"\n', encoding="utf-8"
    )
    (root / "README.md").write_text(
        f"<img src=\"https://img.shields.io/badge/Version-v{version}-blue\" />\n",
        encoding="utf-8",
    )
    (root / "Dockerfile").write_text(f'LABEL version="{version}"\n', encoding="utf-8")
    (root / "docs" / "releases").mkdir(parents=True)
    (root / "docs" / "releases" / f"v{version}.md").write_text(
        f"# Release\n\n> Release code：{code}\n", encoding="utf-8"
    )
    (root / "CHANGELOG.md").write_text(
        f"# Changelog\n\n## [{version}] - 2026-12-16\n", encoding="utf-8"
    )
    return code


class ReleaseToolingTests(unittest.TestCase):
    def test_release_code_mapping(self):
        self.assertEqual(release_code("0.3.11"), "R00F03SP11")
        self.assertEqual(release_code("1.2.3"), "R01F02SP03")
        self.assertEqual(release_code("12.34.56"), "R12F34SP56")
        for bad in ("0.3.10.0", "1.2", "1.2.x", "100.0.0"):
            with self.assertRaises(ValueError):
                release_code(bad)

    def test_consistent_fixture_passes_with_matching_tag(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = _write_release_fixture(root)
            self.assertEqual(check_repository(root), [])
            self.assertEqual(check_repository(root, tag=code), [])

    def test_version_drift_and_missing_evidence_fail(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = _write_release_fixture(root)
            (root / "Dockerfile").write_text('LABEL version="9.9.9"\n', encoding="utf-8")
            (root / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
            (root / "docs" / "releases" / "v1.2.3.md").write_text(
                "# Release\n", encoding="utf-8"
            )
            errors = check_repository(root, tag="R99F99SP99")
            joined = "\n".join(errors)
            self.assertIn("Dockerfile LABEL version mismatch", joined)
            self.assertIn("release note does not contain release code", joined)
            self.assertIn("CHANGELOG.md has no section", joined)
            self.assertIn("does not match release code", joined)
            self.assertEqual(code, "R01F02SP03")

    def test_legacy_four_part_version_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[tool.poetry]\nversion = "0.3.10.0"\n', encoding="utf-8"
            )
            errors = check_repository(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("3-part SemVer", errors[0])


if __name__ == "__main__":
    unittest.main()
