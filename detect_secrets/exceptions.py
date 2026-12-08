class UnableToReadBaselineError(ValueError):
    """Think of this as a 404, if getting a baseline had a HTTPError code."""
    pass


class InvalidBaselineError(ValueError):
    """Think of this as a 400, if getting a baseline had a HTTPError code."""
    pass


class InvalidFile(ValueError):
    """Think of this as a 400, if FileNotFoundError was a 404 HTTPError code."""
    pass


class ConflictingArgumentsError(ValueError):
    """Raised when mutually exclusive command line options are supplied together."""
    pass


class TrustedExtensionsError(Exception):
    """
    Raised when a ``--trusted-extensions`` policy cannot be read or validated,
    or when an enabled local extension is not permitted by the policy.

    Unlike the other exceptions in this module, this is not a ``ValueError``:
    it represents a security policy failure rather than a malformed value, and
    command entry points translate it into an exit code of 2 without running any
    local extensions.
    """
    pass


class SecretNotFoundOnSpecifiedLineError(Exception):
    def __init__(self, line: int) -> None:
        super().__init__(
            'ERROR: Secret not found on line {}!\n'.format(line)
            + 'Try recreating your baseline to fix this issue.',
        )


class NoLineNumberError(Exception):
    def __init__(self) -> None:
        super().__init__(
            'ERROR: No line numbers found in baseline! Line numbers are needed '
            'for auditing secret occurrences. Try recreating your baseline to fix '
            'this issue.',
        )


class AuditConflictError(Exception):
    """
    Raised when an audit cannot save its decisions, because the baseline changed
    underneath it: either a secret it was reviewing disappeared in a concurrent
    refresh, or another audit saved the opposite decision for the same secret.

    When this is raised, none of the audit's decisions are written to the
    baseline.
    """
    pass
