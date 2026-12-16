"""Read-only Harness CLI surface: tool contracts and run inspection.

Runs themselves still use ``hos-ls scan ... --harness``; this module gives
external callers a machine-readable, side-effect-free way to discover tools
and inspect persisted runs.
"""

import json

import click

from src.cli.main import cli
from src.harness import (
    DEFAULT_ARTIFACT_ROOT,
    SCHEMA_VERSION,
    HarnessArtifactError,
    HarnessRunner,
    builtin_tool_specs,
)


@cli.group()
def harness():
    """Harness 只读接口（工具契约 / 运行检查）"""


@harness.command("tools")
def harness_tools():
    """以 JSON 输出现有工具契约"""
    payload = {"schema_version": SCHEMA_VERSION, "tools": list(builtin_tool_specs())}
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2))


@harness.command("inspect")
@click.argument("run_id")
@click.option(
    "--harness-dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Harness 运行工件目录（默认 .hos-ls/harness）",
)
def harness_inspect(run_id, harness_dir):
    """只读检查一次 Harness 运行的状态与工件摘要"""
    runner = HarnessRunner(harness_dir or DEFAULT_ARTIFACT_ROOT)
    try:
        payload = runner.inspect(run_id)
    except (FileNotFoundError, HarnessArtifactError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
