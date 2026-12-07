"""
Review mode ("require review") support.

A baseline created with ``detect-secrets scan --require-review`` requires every
discovered secret to be manually reviewed before the pre-commit hook will allow
it to be committed. Such baselines carry a top-level ``require_review`` marker,
so that every command that reads the baseline can recognize the review mode.

Concurrent processes (a refresh, and one or more interactive audits) are
coordinated through an advisory lock on a sibling file of the baseline. This
only needs to work on Linux, and every process uses the same plain baseline
file path, so a ``flock``-based lock file next to it is sufficient.
"""
import fcntl
from contextlib import contextmanager
from typing import Any
from typing import Dict
from typing import Iterator
from typing import Tuple

from .core.potential_secret import PotentialSecret


#: Top-level key in a baseline document which marks it as requiring review.
REQUIRE_REVIEW_KEY = 'require_review'


def is_review_mode_baseline(baseline: Dict[str, Any]) -> bool:
    """Whether the given (already parsed) baseline document enables review mode."""
    return bool(baseline.get(REQUIRE_REVIEW_KEY, False))


def secret_key(secret: PotentialSecret) -> Tuple[str, str, str]:
    """
    The identity of a hit: relative path, secret type and hashed secret.

    Line numbers deliberately play no part, since a reviewed secret is still the
    same hit after it moves to another line.
    """
    return (secret.filename, secret.type, secret.secret_hash)


def _lock_filename(baseline_filename: str) -> str:
    return f'{baseline_filename}.lock'


@contextmanager
def baseline_lock(baseline_filename: str, shared: bool = False) -> Iterator[None]:
    """
    Holds an advisory lock for the duration of a baseline access.

    The lock lives in a sibling file (which is kept around, rather than removed,
    so that its identity stays stable across processes). An exclusive lock
    serializes writers; a shared lock lets multiple readers observe a baseline
    that a writer has finished saving in full.

    Blocking on the lock lets a refresh (or a second audit) complete while
    another audit is sitting at an input prompt, because the interactive audit
    only holds the exclusive lock while committing its decisions.
    """
    operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    with open(_lock_filename(baseline_filename), 'a+') as lock_file:
        fcntl.flock(lock_file.fileno(), operation)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
