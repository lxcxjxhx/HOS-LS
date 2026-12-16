#!/usr/bin/env python3
"""Release governance helper for HOS-LS (stdlib-only).

Version line: SemVer 3-part MAJOR.MINOR.PATCH.
Release code / canonical tag: R00F00SP00 = R{major:02d}F{minor:02d}SP{patch:02d}.

Commands:
    python scripts/release.py version
    python scripts/release.py code [VERSION]
    python scripts/release.py title
    python scripts/release.py check [--tag TAG]
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[1]
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def release_code(version: str) -> str:
    """Map a 3-part SemVer version to the R00F00SP00 release code."""

    match = SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(
            f"version must be 3-part SemVer MAJOR.MINOR.PATCH, got {version!r}"
        )
    major, minor, patch = (int(part) for part in match.groups())
    if any(part > 99 for part in (major, minor, patch)):
        raise ValueError("R00F00SP00 supports component values 0..99")
    return f"R{major:02d}F{minor:02d}SP{patch:02d}"


def read_current_version(root: Path = ROOT) -> str:
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject)
    if not match:
        raise ValueError("could not find version in pyproject.toml")
    return match.group(1)


def check_repository(root: Path = ROOT, tag: Optional[str] = None) -> List[str]:
    """Return release consistency errors; an empty list means release-ready."""

    errors: List[str] = []
    try:
        version = read_current_version(root)
        code = release_code(version)
    except ValueError as exc:
        return [str(exc)]

    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    if not re.search(rf'(?m)^version\s*=\s*"{re.escape(version)}"', pyproject):
        errors.append("pyproject.toml version mismatch")

    src_init = (root / "src" / "__init__.py").read_text(encoding="utf-8")
    if f"Version: {version}" not in src_init:
        errors.append("src/__init__.py docstring Version mismatch")
    if f'__version__ = "{version}"' not in src_init:
        errors.append("src/__init__.py __version__ mismatch")

    readme_path = root / "README.md"
    readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else ""
    if f"Version-v{version}-" not in readme:
        errors.append("README.md version badge mismatch")

    dockerfile_path = root / "Dockerfile"
    dockerfile = (
        dockerfile_path.read_text(encoding="utf-8") if dockerfile_path.is_file() else ""
    )
    if f'LABEL version="{version}"' not in dockerfile:
        errors.append("Dockerfile LABEL version mismatch")

    release_note = root / "docs" / "releases" / f"v{version}.md"
    if not release_note.is_file():
        errors.append(f"missing release note: {release_note.relative_to(root)}")
    else:
        note_text = release_note.read_text(encoding="utf-8")
        if code not in note_text:
            errors.append(f"release note does not contain release code {code}")

    changelog_path = root / "CHANGELOG.md"
    changelog = (
        changelog_path.read_text(encoding="utf-8") if changelog_path.is_file() else ""
    )
    if f"## [{version}]" not in changelog:
        errors.append(f"CHANGELOG.md has no section for [{version}]")

    if tag is not None and tag != code:
        errors.append(f"tag {tag!r} does not match release code {code!r}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="HOS-LS release governance helper")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version", help="print current package version")
    code_parser = sub.add_parser("code", help="print R00F00SP00 release code")
    code_parser.add_argument("version", nargs="?")
    sub.add_parser("title", help="print GitHub Release title")
    check_parser = sub.add_parser("check", help="verify release metadata consistency")
    check_parser.add_argument("--tag", default=None)
    args = parser.parse_args()

    try:
        if args.command == "version":
            print(read_current_version(ROOT))
            return 0
        version = getattr(args, "version", None) or read_current_version(ROOT)
        if args.command == "code":
            print(release_code(version))
            return 0
        if args.command == "title":
            print(f"{release_code(version)} — v{version}")
            return 0
        if args.command == "check":
            errors = check_repository(ROOT, tag=args.tag)
            if errors:
                for error in errors:
                    print(f"FAIL: {error}", file=sys.stderr)
                return 1
            print(
                f"OK: release {version} ({release_code(version)}) "
                "metadata is consistent"
            )
            return 0
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
