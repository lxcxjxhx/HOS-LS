#!/usr/bin/env python3
"""Go v1 release metadata / claims checker (R00F00SP01)."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_FILE = ROOT / "internal" / "version" / "version.go"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def version_from_source() -> str:
    match = re.search(r'Version\s*=\s*"([^"]+)"', read(VERSION_FILE))
    if not match:
        raise SystemExit("could not read Version from internal/version/version.go")
    return match.group(1)


def release_code(version: str) -> str:
    parts = version.split(".")
    if len(parts) != 3 or any(not p.isdigit() for p in parts):
        raise SystemExit(f"not a 3-part SemVer version: {version}")
    major, minor, patch = (int(p) for p in parts)
    if any(part < 0 or part > 99 for part in (major, minor, patch)):
        raise SystemExit(f"version component out of range 0..99: {version}")
    return f"R{major:02d}F{minor:02d}SP{patch:02d}"


def version_from_tag(tag: str) -> str:
    match = re.fullmatch(r"R(\d{2})F(\d{2})SP(\d{2})", tag.strip())
    if not match:
        raise SystemExit(f"invalid release tag (expected R00F00SP00): {tag}")
    return f"{int(match.group(1))}.{int(match.group(2))}.{int(match.group(3))}"


def check(tag: str | None) -> list[str]:
    errors: list[str] = []
    version = version_from_source()
    code = release_code(version)
    if tag is not None and tag != code:
        errors.append(f"tag {tag} does not match version {version} ({code})")
    dockerfile = read(ROOT / "Dockerfile")
    if f'LABEL version="{version}"' not in dockerfile:
        errors.append(f"Dockerfile missing LABEL version=\"{version}\"")
    readme = read(ROOT / "README.md")
    if f"Version-v{version}" not in readme:
        errors.append(f"README missing Version-v{version} badge")
    if f"Release-{code}" not in readme:
        errors.append(f"README missing Release-{code} badge")
    for banned in ("全面优于 SAST", "企业级零误报", "成本稳定降低 80%", "固定省 80%"):
        if banned in readme:
            errors.append(f"README contains banned claim: {banned}")
    if "不代表" not in readme and "不构成" not in readme:
        errors.append("README must state a boundary (不代表/不构成) for historical metrics/cost")
    notes = ROOT / "docs" / "releases" / f"v{version}.md"
    if not notes.exists():
        errors.append(f"missing release notes: {notes.relative_to(ROOT)}")
    elif f"Release code：{code}" not in read(notes):
        errors.append(f"release notes missing 'Release code：{code}'")
    changelog = read(ROOT / "CHANGELOG.md")
    if f"## [{version}]" not in changelog:
        errors.append(f"CHANGELOG missing section ## [{version}]")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    check_parser = sub.add_parser("check")
    check_parser.add_argument("--tag", default=None)
    sub.add_parser("version")
    sub.add_parser("release-code")
    sub.add_parser("title")
    args = parser.parse_args()
    version = version_from_source()
    code = release_code(version)
    if args.command == "version":
        print(version)
        return 0
    if args.command == "release-code":
        print(code)
        return 0
    if args.command == "title":
        print(f"HOS-LS {code} / v{version}")
        return 0
    if args.command == "check":
        errors = check(args.tag)
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            return 1
        print(f"OK: release {version} ({code}) metadata is consistent")
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
