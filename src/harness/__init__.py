"""Optional harness mode for HOS-LS scans."""

from .core import (
    DEFAULT_ARTIFACT_ROOT,
    SCHEMA_VERSION,
    HarnessArtifactError,
    HarnessRun,
    HarnessRunner,
    HarnessState,
    StoredScanResult,
    ToolRegistry,
    ToolSpec,
    builtin_tool_specs,
    inspect_run,
    replay_run,
)
from .policy import (
    ENV_ALLOWED_ROOTS,
    allowed_roots_from_env,
    resolve_target_within_roots,
)

__all__ = [
    "ENV_ALLOWED_ROOTS",
    "allowed_roots_from_env",
    "resolve_target_within_roots",
    "DEFAULT_ARTIFACT_ROOT",
    "SCHEMA_VERSION",
    "HarnessArtifactError",
    "HarnessRun",
    "HarnessRunner",
    "HarnessState",
    "StoredScanResult",
    "ToolRegistry",
    "ToolSpec",
    "builtin_tool_specs",
    "inspect_run",
    "replay_run",
]
