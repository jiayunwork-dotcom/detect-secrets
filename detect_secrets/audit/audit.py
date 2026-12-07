"""
The audit module allows analysts to easily scan the baseline, and verify whether
the secrets flagged are actually secrets.
"""
from typing import Dict
from typing import Optional
from typing import Tuple

from . import io
from ..core import baseline
from ..exceptions import AuditConflictError
from ..exceptions import NoLineNumberError
from ..exceptions import SecretNotFoundOnSpecifiedLineError
from ..review import baseline_lock
from ..review import is_review_mode_baseline
from ..review import secret_key
from ..types import SecretContext
from ..util.code_snippet import get_code_snippet
from .common import get_baseline_from_file
from .common import get_raw_secret_from_file
from .common import open_file
from .iterator import BidirectionalIterator
from .iterator import get_secret_iterator


def audit_baseline(filename: str) -> None:
    """
    :raises: InvalidBaselineError
    :raises: AuditConflictError: in review mode, if the baseline changed
        underneath this audit (a reviewed secret disappeared, or another audit
        saved the opposite decision). No decisions are saved in this case.
    """
    # In review mode, take a shared lock while reading so we don't observe a
    # baseline that a concurrent writer is midway through saving.
    if baseline.is_review_mode(filename):
        with baseline_lock(filename, shared=True):
            raw_baseline = baseline.load_from_file(filename)
            require_review = is_review_mode_baseline(raw_baseline)
            secrets = baseline.load(raw_baseline, filename)
    else:
        require_review = False
        secrets = get_baseline_from_file(filename)

    secrets.trim()
    decisions = _classify_secrets(get_secret_iterator(secrets))
    if not decisions:
        return

    if not require_review:
        io.print_message('Saving progress...')
        baseline.save_to_file(secrets, filename)
        return

    _commit_review_decisions(filename, decisions)


def _commit_review_decisions(
    filename: str,
    decisions: Dict[Tuple[str, str, str], Optional[bool]],
) -> None:
    """
    Commits review-mode decisions under an exclusive lock.

    The baseline is re-read from disk at commit time, so that decisions made by
    concurrent audits and refreshes are taken into account:

    - a decision can only be saved for a hit that was present when this audit
      started and which is still present in the latest baseline;
    - two audits deciding differently on the same still-present hit resolve in
      favor of whichever saved first.

    If any decision targets a disappeared hit, or conflicts with an opposite
    decision already saved, the whole commit is rejected (exit 2 upstream) and
    none of this audit's decisions are written.
    """
    with baseline_lock(filename):
        disk_baseline = baseline.load_from_file(filename)
        disk_secrets = baseline.load(disk_baseline, filename)

        disk_decisions = {
            secret_key(secret): secret.is_secret
            for _, secret in disk_secrets
        }

        conflicts = []
        for key, decision in decisions.items():
            if key not in disk_decisions:
                # The hit disappeared (in a refresh) while we were auditing.
                conflicts.append(key)
            elif disk_decisions[key] is not None and disk_decisions[key] != decision:
                # Another audit already saved the opposite decision.
                conflicts.append(key)

        if conflicts:
            raise AuditConflictError(
                'The baseline changed while auditing; none of your decisions were saved.\n'
                'Re-run `detect-secrets audit` to review the current baseline.',
            )

        for _, secret in disk_secrets:
            key = secret_key(secret)
            if key in decisions:
                secret.is_secret = decisions[key]

        io.print_message('Saving progress...')
        baseline.save_to_file(disk_secrets, filename, require_review=True)


def _classify_secrets(
    iterator: BidirectionalIterator,
) -> Dict[Tuple[str, str, str], Optional[bool]]:
    """
    Walks the interactive prompt, collecting the decisions made.

    :returns: a mapping of hit identity (relative path, type, hashed secret) to
        the recorded decision. A ``None`` decision means a previously labelled
        hit was cleared. Decisions are only saved once the whole session ends
        (when the user finishes, or presses q).
    """
    decisions: Dict[Tuple[str, str, str], Optional[bool]] = {}

    for secret in iterator:
        try:
            secret.secret_value = get_raw_secret_from_file(secret)
            io.clear_screen()
            io.print_context(
                SecretContext(
                    current_index=iterator.index + 1,
                    num_total_secrets=len(iterator.collection),
                    secret=secret,
                    snippet=get_code_snippet(
                        lines=open_file(secret.filename).raw_lines,
                        line_number=secret.line_number,
                    ),
                ),
            )

            decision = io.get_user_decision(can_step_back=iterator.can_step_back())
        except SecretNotFoundOnSpecifiedLineError as e:
            io.clear_screen()
            io.print_secret_not_found(
                SecretContext(
                    current_index=iterator.index + 1,
                    num_total_secrets=len(iterator.collection),
                    secret=secret,
                    error=e,
                ),
            )

            decision = io.get_user_decision(
                prompt_secret_decision=False,
                can_step_back=iterator.can_step_back(),
            )
        except NoLineNumberError as e:
            io.print_error(str(e))
            break

        if decision == io.InputOptions.QUIT:
            io.print_message('Quitting...')
            break

        if decision == io.InputOptions.BACK:
            iterator.step_back_on_next_iteration()

        # The question asked is: "Should this string be committed to the repository?"
        elif decision == io.InputOptions.NO:
            secret.is_secret = True
            decisions[secret_key(secret)] = True
        elif decision == io.InputOptions.YES:
            secret.is_secret = False
            decisions[secret_key(secret)] = False
        elif decision == io.InputOptions.SKIP and secret.is_secret is not None:
            # This handles the case of back-stepping to clear a mistake.
            # This is not triggered for pre-labelled secrets, as pre-labelled secrets will be
            # excluded from this iterator.
            secret.is_secret = None
            decisions[secret_key(secret)] = None

    return decisions
