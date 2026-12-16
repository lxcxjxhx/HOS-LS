"""Supply-chain catalog/typosquat checks (issue #70)."""

from __future__ import annotations

import unittest

from src.analyzers.dependency_chain_analyzer import (
    DependencyChainAnalyzer,
    _SupplyChainRiskAssessor,
)
from src.analyzers.dependency_models import (
    DependencyInfo,
    Ecosystem,
    WarningType,
)


def _dep(name: str, ecosystem: Ecosystem) -> DependencyInfo:
    return DependencyInfo(name=name, ecosystem=ecosystem)


class DependencyCatalogTests(unittest.TestCase):
    def setUp(self):
        self.assessor = _SupplyChainRiskAssessor()

    def _typo_warnings(self, deps):
        return [
            warning
            for warning in self.assessor._check_typosquatting(deps)
            if warning.warning_type == WarningType.TYPOSQUATTING
        ]

    def test_obvious_pypi_typo_is_reported(self):
        warnings = self._typo_warnings([_dep("reqeusts", Ecosystem.PYPI)])

        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0].dependency_name, "reqeusts")
        self.assertEqual(warnings[0].metadata["similar_to"], "requests")
        self.assertEqual(warnings[0].metadata["ecosystem"], "PyPI")

    def test_known_package_name_is_not_reported(self):
        for name in ("requests", "numpy", "fastapi", "langchain-core"):
            warnings = self._typo_warnings([_dep(name, Ecosystem.PYPI)])
            self.assertEqual(warnings, [], f"unexpected warning for {name}")

    def test_npm_and_maven_typos_and_baselines(self):
        npm_warnings = self._typo_warnings([_dep("recat", Ecosystem.NPM)])
        self.assertEqual(len(npm_warnings), 1)
        self.assertEqual(npm_warnings[0].metadata["similar_to"], "react")
        self.assertEqual(self._typo_warnings([_dep("react", Ecosystem.NPM)]), [])

        maven_typo = self._typo_warnings(
            [_dep("org.springframework:spring-c0re", Ecosystem.MAVEN)]
        )
        self.assertEqual(len(maven_typo), 1)
        self.assertEqual(
            maven_typo[0].metadata["similar_to"],
            "org.springframework:spring-core",
        )
        self.assertEqual(
            self._typo_warnings(
                [_dep("org.springframework:spring-core", Ecosystem.MAVEN)]
            ),
            [],
        )

    def test_deprecated_packages_are_reported_without_typo_duplicates(self):
        deprecated = self.assessor._check_unmaintained(
            [
                _dep("nose", Ecosystem.PYPI),
                _dep("request", Ecosystem.NPM),
                _dep("requests", Ecosystem.PYPI),
            ]
        )
        names = {warning.dependency_name for warning in deprecated}
        self.assertEqual(names, {"nose", "request"})
        self.assertTrue(
            all(w.warning_type == WarningType.UNMAINTAINED for w in deprecated)
        )

    def test_catalog_tables_are_non_empty_and_do_not_overlap_deprecated(self):
        from src.analyzers.dependency_models import (
            _DEPRECATED_PACKAGES,
            _WELL_KNOWN_PACKAGES,
        )

        for ecosystem in ("PyPI", "npm", "Maven"):
            self.assertTrue(_WELL_KNOWN_PACKAGES[ecosystem])
        overlap = {
            eco: set(_WELL_KNOWN_PACKAGES[eco]) & _DEPRECATED_PACKAGES[eco]
            for eco in _WELL_KNOWN_PACKAGES
        }
        self.assertEqual({k: v for k, v in overlap.items() if v}, {})


class AnalyzerCatalogWiringTests(unittest.TestCase):
    def test_risk_assessor_uses_the_shared_catalog(self):
        from src.analyzers import dependency_chain_analyzer as module
        from src.analyzers.dependency_models import _WELL_KNOWN_PACKAGES

        self.assertIs(module._WELL_KNOWN_PACKAGES, _WELL_KNOWN_PACKAGES)
        self.assertTrue(hasattr(DependencyChainAnalyzer, "analyze"))


if __name__ == "__main__":
    unittest.main()
