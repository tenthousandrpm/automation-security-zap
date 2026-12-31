"""Links a security test to the Finding that it exposes."""

import pytest

ISSUES_URL = "https://github.com/tenthousandrpm/automation-security-zap/issues"


def finding(issue: int) -> pytest.MarkDecorator:
    """Expect a test to fail because of a Finding, and fail the run once the problem is gone.

    Only a failed assertion is expected. A request that gets no answer still fails the run.
    """
    return pytest.mark.xfail(raises=AssertionError, strict=True, reason=f"{ISSUES_URL}/{issue}")
