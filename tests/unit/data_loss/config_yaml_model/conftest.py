"""The fixture every module of this directory shares."""

import pytest

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)


@pytest.fixture(autouse=True)
def _warned_afresh():
    """Each test starts and ends with no option refusal already warned about.

    An option value a scan refuses and replaces is warned about once per
    (key, value) pair for the process. A case that asserts one warning, or none,
    would otherwise be satisfied or spoiled by a test that ran before it in the
    same worker.
    """
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()
