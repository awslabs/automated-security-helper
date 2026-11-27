"""Scanner version pins recorded by the projects of a workspace.

Every case starts from three projects whose pins for one scanner can all be
satisfied, makes web's pin out of spec, and asserts that the workspace is
refused naming the scanner and the project, or that the pin reads as no
constraint where the module documents that.
"""

import sys
from types import SimpleNamespace

import pytest

from automated_security_helper.core.exceptions import WorkspaceDefinitionError
from automated_security_helper.workspace.resolver import _validate_scanner_pins
from automated_security_helper.workspace.scanner_pins import PinVerdict, compare_pins
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit

_NO_DIGIT_LIMIT = not getattr(sys, "get_int_max_str_digits", lambda: 0)()
REFUSAL = "ASH cannot prove any version satisfies both"


def _projects(web_pin, *, api=">=1.125.0,<2.0.0", docs=">=1.140.0"):
    def project(key, pins):
        return SimpleNamespace(key=key, scanner_pins=pins)

    return [
        project("api", {"semgrep": api}),
        project("web", {} if web_pin is None else {"semgrep": web_pin}),
        project("docs", {"semgrep": docs}),
    ]


def _validate(projects, tmp_path):
    definition = SimpleNamespace(path=tmp_path / "dev.code-workspace")
    return _validate_scanner_pins(definition, projects)


def test_the_unmutated_pins_are_compatible(tmp_path):
    assert _validate(_projects(">=1.130.0"), tmp_path) is None


@pytest.mark.parametrize(
    "web_pin",
    [pytest.param("", id="empty-field"), pytest.param(None, id="missing-field")],
)
def test_a_pin_that_is_empty_or_absent_is_no_constraint(tmp_path, web_pin):
    assert _validate(_projects(web_pin), tmp_path) is None


@pytest.mark.parametrize(
    "web_pin",
    [
        pytest.param(">=1.125.0rc1", id="bad-enum"),
        pytest.param("~=1", id="bad-enum-compatible-release"),
        pytest.param(">=1.0 @ file:///repo", id="bad-path"),
        pytest.param(">=1.0" + LONE_SURROGATE, id="lone-surrogate"),
        pytest.param(">=1.", id="truncated"),
        pytest.param(
            ">=" + chr(0x661) + "." + chr(0x660), id="bad-enum-non-ascii-digits"
        ),
        pytest.param(
            ">=" + "9" * (getattr(sys, "get_int_max_str_digits", lambda: 4300)() + 1),
            marks=pytest.mark.skipif(
                _NO_DIGIT_LIMIT, reason="no integer digit limit on this interpreter"
            ),
            id="out-of-range",
        ),
    ],
)
def test_a_pin_the_module_cannot_order_is_refused_naming_scanner_and_project(
    tmp_path, web_pin
):
    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        _validate(_projects(web_pin), tmp_path)

    assert_refusal(
        excinfo, WorkspaceDefinitionError, "scanner 'semgrep'", "web", REFUSAL
    )


@pytest.mark.parametrize(
    "pin",
    [
        pytest.param(">=" + chr(0x661) + "." + chr(0x660), id="non-ascii-digits"),
        pytest.param(
            ">=" + "9" * (getattr(sys, "get_int_max_str_digits", lambda: 4300)() + 1),
            marks=pytest.mark.skipif(
                _NO_DIGIT_LIMIT, reason="no integer digit limit on this interpreter"
            ),
            id="out-of-range",
        ),
    ],
)
def test_the_comparison_calls_such_a_pin_undecidable(pin):
    assert compare_pins(pin, ">=2.0") is PinVerdict.UNDECIDABLE


def test_pins_that_agree_pairwise_but_never_together_are_refused(tmp_path):
    projects = _projects(">=2,<4", api=">=1,<3", docs="!=2.*")

    with pytest.raises(WorkspaceDefinitionError) as excinfo:
        _validate(projects, tmp_path)

    assert_refusal(
        excinfo,
        WorkspaceDefinitionError,
        "every pair of its pins can be satisfied, but no one version satisfies all of them together",
    )
