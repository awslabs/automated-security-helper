"""The fixture every module of this directory shares."""

import pytest

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)


@pytest.fixture(autouse=True)
def _warned_afresh():
    """Each test starts and ends with no option refusal already warned about.

    An option value a scan refuses and replaces is warned about once per
    (key, value) pair for the process. A case that asserts no warning, as the
    one for an unrelated override does, would otherwise be satisfied by a pair an
    earlier test in the same worker had already warned about.
    """
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()
