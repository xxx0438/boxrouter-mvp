"""Provider-side searchable marker for session-resume rebuild spawns.

Remaining Low window (challenge 950f137): if the process dies after
``adapter.spawn`` returns but before ``save_sandbox``, the provider-side resource
exists while the database has no sandbox row. The pre-allocated control-plane id
(``resume_sandbox_id``) cannot locate it because the provider's native id is only
known after spawn.

For providers whose resource is backed by the local sandbox directory (the
``local_process`` adapter and cloud adapters running in explicit local
simulation), the native id is a directory name that BoxRouter can choose. Before
``adapter.spawn`` the runtime derives a marker directory name from the planned
sandbox id, persists it in ``spawn_provider_intents``, and asks the local adapter
(through a context variable, never through request data) to use that name. If the
process dies in the window, abandoned-resume recovery finds the intent for the
planned id and removes the directory when no sandbox row references it.

Real cloud providers and Docker choose their own ids and are not covered; this
module makes no claim about them.
"""
from __future__ import annotations

import contextlib
import re
from contextvars import ContextVar
from typing import Iterator, Optional

MARKER_PREFIX = "local_rs_"
_MARKER_RE = re.compile(r"^local_rs_[0-9a-f]{12}$")
_PLANNED_RE = re.compile(r"^sbx_([0-9a-f]{12})$")

_SPAWN_MARKER: ContextVar[Optional[str]] = ContextVar("boxrouter_spawn_marker", default=None)


def marker_for_planned_sandbox(planned_sandbox_id: Optional[str]) -> Optional[str]:
    if not planned_sandbox_id:
        return None
    m = _PLANNED_RE.match(planned_sandbox_id)
    if not m:
        return None
    return f"{MARKER_PREFIX}{m.group(1)}"


def is_valid_marker(marker: Optional[str]) -> bool:
    return bool(marker) and bool(_MARKER_RE.match(marker or ""))


def current_spawn_marker() -> Optional[str]:
    marker = _SPAWN_MARKER.get()
    return marker if is_valid_marker(marker) else None


@contextlib.contextmanager
def bind_spawn_marker(marker: Optional[str]) -> Iterator[None]:
    token = _SPAWN_MARKER.set(marker if is_valid_marker(marker) else None)
    try:
        yield
    finally:
        _SPAWN_MARKER.reset(token)
