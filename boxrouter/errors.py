from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ErrorCategory(str, Enum):
    AUTH_ERROR = "auth_error"
    QUOTA_EXHAUSTED = "quota_exhausted"
    RATE_LIMITED = "rate_limited"
    TRANSIENT_NETWORK = "transient_network"
    SANDBOX_EXTERNAL_DELETED = "sandbox_external_deleted"
    CAPACITY_BUSY = "capacity_busy"
    COMMAND_TIMEOUT = "command_timeout"
    COMMAND_NONZERO_EXIT = "command_nonzero_exit"
    UNKNOWN = "unknown"


class RetryAction(str, Enum):
    RETRY_SAME_PROVIDER = "retry_same_provider"
    FAILOVER_PROVIDER = "failover_provider"
    NO_RETRY = "no_retry"


@dataclass(frozen=True)
class ClassifiedError:
    category: ErrorCategory
    action: RetryAction
    message: str


def classify_error(error: Exception | str) -> ClassifiedError:
    """
    v0.7 Structured Error Classifier.

    Prevents blind retries on unrecoverable auth/billing errors while enabling
    fast backoff on 429/5xx and failover on quota exhaustion or regional outage.
    """
    msg = str(error)
    low = msg.lower()

    if any(k in low for k in ("401", "403", "unauthorized", "invalid api key", "missing api key", "forbidden")):
        return ClassifiedError(ErrorCategory.AUTH_ERROR, RetryAction.NO_RETRY, msg)

    if any(k in low for k in ("402", "quota exhausted", "insufficient credit", "billing", "payment required")):
        return ClassifiedError(ErrorCategory.QUOTA_EXHAUSTED, RetryAction.FAILOVER_PROVIDER, msg)

    if any(k in low for k in ("429", "rate limit", "too many requests", "throttl")):
        return ClassifiedError(ErrorCategory.RATE_LIMITED, RetryAction.RETRY_SAME_PROVIDER, msg)

    if any(k in low for k in ("concurrency_saturated", "capacity reservation", "provider_quota_busy")):
        return ClassifiedError(ErrorCategory.CAPACITY_BUSY, RetryAction.RETRY_SAME_PROVIDER, msg)

    if any(k in low for k in ("404", "not found", "sandbox gone", "external deleted")):
        return ClassifiedError(ErrorCategory.SANDBOX_EXTERNAL_DELETED, RetryAction.RETRY_SAME_PROVIDER, msg)

    if any(k in low for k in ("500", "502", "503", "504", "timeout", "timed out", "connection", "outage", "unavailable")):
        return ClassifiedError(ErrorCategory.TRANSIENT_NETWORK, RetryAction.FAILOVER_PROVIDER, msg)

    return ClassifiedError(ErrorCategory.UNKNOWN, RetryAction.RETRY_SAME_PROVIDER, msg)
