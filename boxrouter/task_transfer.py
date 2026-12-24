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


# N-1: budget reservations created by spawn() while a session resume is in flight are
# stamped with job_id "sresume-session:<session_id>" so crash recovery can release a
# reservation left behind by a resume process that died inside spawn().
RESUME_RESERVATION_JOB_PREFIX = "sresume-session:"
_RESUME_SESSION_ID: ContextVar[Optional[str]] = ContextVar("boxrouter_resume_session_id", default=None)

# N-1: sandbox id pre-allocated and persisted on the session row BEFORE spawn() is called,
# so a crash anywhere inside spawn() still leaves a pointer to the rebuilt sandbox.
_RESUME_PLANNED_SANDBOX_ID: ContextVar[Optional[str]] = ContextVar(
    "boxrouter_resume_planned_sandbox_id", default=None
)


def current_resume_reservation_job_id() -> Optional[str]:
    sid = _RESUME_SESSION_ID.get()
    return f"{RESUME_RESERVATION_JOB_PREFIX}{sid}" if sid else None


def planned_resume_sandbox_id() -> Optional[str]:
    return _RESUME_PLANNED_SANDBOX_ID.get()


@contextlib.contextmanager
def bind_resume_session(session_id: str, planned_sandbox_id: Optional[str] = None) -> Iterator[None]:
    t1 = _RESUME_SESSION_ID.set(session_id)
    t2 = _RESUME_PLANNED_SANDBOX_ID.set(planned_sandbox_id)
    try:
        yield
    finally:
        _RESUME_PLANNED_SANDBOX_ID.reset(t2)
        _RESUME_SESSION_ID.reset(t1)
