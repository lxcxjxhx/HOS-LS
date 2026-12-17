#!/usr/bin/env python3
"""Build candidate HOS-LS Go binaries for supported platforms + checksums.

This script is intentionally candidate-only: it does not create tags or
GitHub Releases. Release publication is handled after parity acceptance.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "go"
TARGETS = [
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
]
MODULE = "github.com/lxcxjxhx/hos-ls/internal/version"


def find_go() -> str:
    found = shutil.which("go")
    if found:
        return found
    for candidate in (r"C:\Go\bin\go.exe", r"C:\Program Files\Go\bin\go.exe"):
        if Path(candidate).exists():
            return candidate
    raise SystemExit("go toolchain not found")


def git_short_commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_version() -> str:
    return subprocess.check_output(
        [sys.executable, str(ROOT / "scripts" / "check_go_release.py"), "version"],
        cwd=ROOT, text=True,
    ).strip()


def main() -> int:
    version = os.environ.get("HOS_LS_VERSION", "").strip() or source_version()
    commit = os.environ.get("HOS_LS_COMMIT", "").strip() or git_short_commit()
    go = find_go()
    if OUT.exists():
        shutil.rmtree(OUT)
    outputs: list[Path] = []
    ldflags = (
        f"-s -w -X {MODULE}.Version={version} "
        f"-X {MODULE}.Commit={commit}"
    )
    for goos, goarch in TARGETS:
        suffix = ".exe" if goos == "windows" else ""
        output = OUT / f"hos-ls-{goos}-{goarch}{suffix}"
        env = os.environ.copy()
        env.update({"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"})
        command = [go, "build", "-trimpath", "-ldflags", ldflags, "-o", str(output), "./cmd/hos-ls"]
        print("+", " ".join(command), f"[{goos}/{goarch}]")
        subprocess.run(command, cwd=ROOT, env=env, check=True)
        outputs.append(output)
    checksum_lines = []
    for path in sorted(outputs):
        digest = sha256(path)
        checksum_lines.append(f"{digest}  {path.name}")
    checksum_file = OUT / "checksums.txt"
    checksum_file.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    print(f"wrote {len(outputs)} candidates and {checksum_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
