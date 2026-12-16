"""Optional target-root policy for harness/MCP callers.

If ``HOS_LS_HARNESS_ALLOWED_ROOTS`` is set, resolved scan targets must stay
inside one of the listed directories. Unset/blank means no extra restriction
(same boundary as the existing CLI).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Optional, Tuple

ENV_ALLOWED_ROOTS = "HOS_LS_HARNESS_ALLOWED_ROOTS"


def allowed_roots_from_env(value: Optional[str] = None) -> Tuple[Path, ...]:
    """Parse os.pathsep-separated directories from the policy env variable."""

    raw = os.environ.get(ENV_ALLOWED_ROOTS, "") if value is None else value
    return tuple(
        Path(part.strip()).expanduser() for part in raw.split(os.pathsep) if part.strip()
    )


def resolve_target_within_roots(
    target: str,
    allowed_roots: Iterable[Path],
) -> Path:
    """Resolve a target path and enforce containment when roots are configured."""

    resolved = Path(target).expanduser().resolve(strict=False)
    roots = tuple(allowed_roots)
    if not roots:
        return resolved
    for root in roots:
        root_resolved = Path(root).expanduser().resolve(strict=False)
        try:
            resolved.relative_to(root_resolved)
            return resolved
        except ValueError:
            continue
    raise PermissionError(f"target outside allowed roots: {target}")
