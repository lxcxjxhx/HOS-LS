#!/usr/bin/env python3
"""Guard public product claims against arithmetic and scope drift.

Stdlib-only. Verifies that README.md and docs/productization-plan.md keep the
agreed small-sample denominators, cost-record wording, cascade default facts,
and banned superiority claims. This guards wording, not the raw evidence pack.
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
PLAN = ROOT / "docs" / "productization-plan.md"

METRICS = (
    ("确认率", 21, 50, 42.0),
    ("patched 误报", 14, 50, 28.0),
    ("高危识别", 27, 50, 54.0),
    ("Pair-Correct", 13, 50, 26.0),
)
COST_ESTIMATE_CNY = 25.4
COST_ACTUAL_CNY = 5.02

README_REQUIRED = (
    "小样本 50 对",
    "确认率 21/50=42%",
    "patched 误报 14/50=28%",
    "高危识别 27/50=54%",
    "Pair-Correct 13/50=26%",
    "不是全量基准或生产 SLA",
    "逐样本原始结果与账单尚待归档",
    "`sast_prefilter.enabled` 默认是 `false`",
    "mode: cascade",
    "skip_ai_if_no_hits: false",
    "2026-08-16",
    "¥25.4",
    "¥5.02",
    "约为 **1/5**",
    "不是普遍保证",
)
README_FORBIDDEN = (
    "实测约 1/5",
    "-c hos-ls-opt",
    "误报仅 28%",
    "全面优于 SAST",
    "成本稳定降低 80%",
    "企业级零误报",
)
PLAN_REQUIRED = (
    "小样本 50 对",
    "42.0%（21/50）",
    "28.0%（14/50）",
    "不是长期折扣承诺",
    "对外表述红线",
)


def check_claims(readme_text: str, plan_text: str) -> list[str]:
    errors: list[str] = []

    for label, numerator, denominator, percent in METRICS:
        expected = round(numerator / denominator * 100, 1)
        if expected != percent:
            errors.append(
                f"metric arithmetic broken: {label} {numerator}/{denominator} "
                f"!= {percent}%"
            )

    actual_ratio = COST_ACTUAL_CNY / COST_ESTIMATE_CNY
    if abs(actual_ratio - 0.2) > 0.01:
        errors.append(
            f"cost ratio broken: {COST_ACTUAL_CNY}/{COST_ESTIMATE_CNY} "
            f"= {actual_ratio:.3f}, expected ~0.20"
        )

    for required in README_REQUIRED:
        if required not in readme_text:
            errors.append(f"README missing required claim boundary: {required!r}")
    for forbidden in README_FORBIDDEN:
        if forbidden in readme_text:
            errors.append(f"README contains unsupported claim wording: {forbidden!r}")
    for required in PLAN_REQUIRED:
        if required not in plan_text:
            errors.append(f"productization plan missing required wording: {required!r}")
    return errors


def main() -> int:
    errors = check_claims(
        README.read_text(encoding="utf-8"),
        PLAN.read_text(encoding="utf-8"),
    )
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("OK: product metric/cost claims and boundary wording are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
