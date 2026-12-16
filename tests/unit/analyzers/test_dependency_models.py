"""Unit tests for dependency data models (issue #71)."""

from __future__ import annotations

import unittest

from src.analyzers.dependency_models import (
    DependencyInfo,
    DependencyReport,
    Ecosystem,
    VersionRange,
)


def _range(
    raw_spec: str,
    *,
    min_version=None,
    max_version=None,
    min_inclusive=True,
    max_inclusive=False,
    exact_version=None,
) -> VersionRange:
    return VersionRange(
        raw_spec=raw_spec,
        min_version=min_version,
        max_version=max_version,
        min_inclusive=min_inclusive,
        max_inclusive=max_inclusive,
        exact_version=exact_version,
    )


class VersionRangeTests(unittest.TestCase):
    def test_bounded_range_boundaries(self):
        version_range = _range(
            ">=1.0.0,<2.0.0",
            min_version="1.0.0",
            max_version="2.0.0",
        )

        self.assertTrue(version_range.matches("1.0.0"))
        self.assertTrue(version_range.matches("1.9.9"))
        self.assertFalse(version_range.matches("2.0.0"))
        self.assertFalse(version_range.matches("0.9.9"))

    def test_prerelease_is_below_its_release(self):
        version_range = _range(
            ">=1.0.0,<2.0.0",
            min_version="1.0.0",
            max_version="2.0.0",
        )

        # SemVer/PEP 440: 1.0.0rc1 < 1.0.0, so it is outside the lower bound.
        self.assertFalse(version_range.matches("1.0.0rc1"))
        self.assertFalse(version_range.matches("1.0.0-rc.1"))
        self.assertFalse(version_range.matches("1.0.0b1"))
        self.assertTrue(version_range.matches("1.0.0.post1"))
        self.assertTrue(version_range.matches("1.0.1rc1"))

    def test_prerelease_ordering_chain(self):
        ordered = [
            "1.0.0.dev1",
            "1.0.0a1",
            "1.0.0b1",
            "1.0.0rc1",
            "1.0.0",
            "1.0.0.post1",
            "1.0.1",
        ]
        for lower, higher in zip(ordered, ordered[1:]):
            self.assertEqual(
                VersionRange._compare_versions(lower, higher),
                -1,
                f"{lower} should sort before {higher}",
            )

    def test_equivalent_spellings_and_metadata(self):
        self.assertEqual(VersionRange._compare_versions("1.0.0", "1.0.0.0"), 0)
        self.assertEqual(VersionRange._compare_versions("1.0.0-rc.1", "1.0.0rc1"), 0)
        self.assertEqual(VersionRange._compare_versions("1.0.0+build.7", "1.0.0"), 0)
        self.assertEqual(VersionRange._compare_versions("1.0.0.Final", "1.0.0"), 0)

    def test_empty_only_lower_and_only_upper_ranges(self):
        self.assertTrue(_range("").matches("1.2.3"))
        self.assertFalse(_range("").matches("not-a-version"))

        lower_only = _range(">=1.0.0", min_version="1.0.0")
        self.assertFalse(lower_only.matches("1.0.0rc1"))
        self.assertTrue(lower_only.matches("1.0.0"))
        self.assertTrue(lower_only.matches("9.0.0"))

        upper_only = _range("<2.0.0", max_version="2.0.0")
        self.assertTrue(upper_only.matches("1.9.9"))
        self.assertFalse(upper_only.matches("2.0.0"))

    def test_exclusive_lower_and_inclusive_upper(self):
        exclusive_min = _range(
            ">1.0.0,<2.0.0",
            min_version="1.0.0",
            max_version="2.0.0",
            min_inclusive=False,
        )
        self.assertFalse(exclusive_min.matches("1.0.0"))
        self.assertTrue(exclusive_min.matches("1.0.1"))

        inclusive_max = _range(
            ">=1.0.0,<=2.0.0",
            min_version="1.0.0",
            max_version="2.0.0",
            max_inclusive=True,
        )
        self.assertTrue(inclusive_max.matches("2.0.0"))
        self.assertFalse(inclusive_max.matches("2.0.1"))

    def test_exact_version_and_invalid_input(self):
        exact = _range("==1.0.0", exact_version="1.0.0")
        self.assertTrue(exact.matches("1.0.0"))
        self.assertTrue(exact.matches("1.0.0.0"))
        self.assertFalse(exact.matches("1.0.0rc1"))
        self.assertFalse(exact.matches("2.0.0"))

        self.assertFalse(_range(">=1.0.0", min_version="1.0.0").matches(""))
        self.assertFalse(_range(">=bad", min_version="bad").matches("1.0.0"))


class EcosystemAndReportTests(unittest.TestCase):
    def test_ecosystem_alias_is_pinned(self):
        self.assertIs(Ecosystem.GRADLE, Ecosystem.MAVEN)
        self.assertIs(Ecosystem("Maven"), Ecosystem.MAVEN)
        self.assertEqual(Ecosystem.MAVEN.value, "Maven")

    def test_report_defaults_are_independent_lists(self):
        first = DependencyReport(project_path="/a")
        second = DependencyReport(project_path="/b")

        first.dependencies.append(DependencyInfo(name="requests"))
        first.vulnerable_deps.append(object())
        first.supply_chain_warnings.append(object())
        first.manifest_files.append("requirements.txt")
        first.analysis_metadata["source"] = "test"

        self.assertEqual(second.dependencies, [])
        self.assertEqual(second.vulnerable_deps, [])
        self.assertEqual(second.supply_chain_warnings, [])
        self.assertEqual(second.manifest_files, [])
        self.assertEqual(second.analysis_metadata, {})

    def test_dependency_info_metadata_is_independent(self):
        first = DependencyInfo(name="requests")
        second = DependencyInfo(name="flask")

        first.metadata["version"] = "2.0.0"
        self.assertEqual(second.metadata, {})
        self.assertEqual(first.display_version, "unspecified")


if __name__ == "__main__":
    unittest.main()
