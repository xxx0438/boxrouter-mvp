"""Scheduler-only channel for transferring a claimed task's budget reservation (T-3).

The public ``BoxRouter.spawn`` and ``WarmSandboxPool.acquire`` signatures no longer accept
``_task_reservation_id`` / ``_task_job_id``. Only the durable scheduler binds a transfer,
through :func:`bind_task_reservation`, for the duration of one claimed task execution.
The binding lives in a :mod:`contextvars` variable, so it is visible only inside the
worker thread/context that claimed the task and cannot be supplied by request data.
"""
from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Iterator, Optional, Tuple

_BOUND_TASK_RESERVATION: ContextVar[Optional[Tuple[str, str]]] = ContextVar(
    "boxrouter_bound_task_reservation", default=None
)


def bound_task_reservation() -> Optional[Tuple[str, str]]:
    """Return ``(reservation_id, job_id)`` bound by the scheduler in this context, if any."""
    return _BOUND_TASK_RESERVATION.get()


@contextlib.contextmanager
def bind_task_reservation(reservation_id: str, job_id: str) -> Iterator[None]:
    token = _BOUND_TASK_RESERVATION.set((reservation_id, job_id))
    try:
        yield
    finally:
        _BOUND_TASK_RESERVATION.reset(token)


# T-1: while a session resume is in flight, cost records written by spawn()/native resume
# in this context are tagged with the resume attempt token (stored in cost task_id as
# "sresume:<token>"), so crash recovery can tell whether the attempt was already charged.
_RESUME_COST_TAG: ContextVar[Optional[str]] = ContextVar("boxrouter_resume_cost_tag", default=None)
RESUME_COST_TAG_PREFIX = "sresume:"


def current_resume_cost_tag() -> Optional[str]:
    tok = _RESUME_COST_TAG.get()
    return f"{RESUME_COST_TAG_PREFIX}{tok}" if tok else None


@contextlib.contextmanager
def tag_resume_costs(resume_token: str) -> Iterator[None]:
    token = _RESUME_COST_TAG.set(resume_token)
    try:
        yield
    finally:
        _RESUME_COST_TAG.reset(token)
