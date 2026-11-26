"""A path that resolves to a symlink loop, or to a name the system refuses, reaches
the path trust checks: each must answer with a refusal and never raise out of
config resolution. Outside the scanned tree the reason (or the judgment) says that
resolving the name stopped before it finished; inside it the reason names the tree.

The checks run here are the four that decide who wrote a tool config path:
``operator_reason`` (the guarded one, which catches ``OSError`` and
``RuntimeError`` itself) and the three that do not guard their own calls,
``scanned_tree_judgment``, ``scanned_tree_reason`` and ``scanned_checkout_reason``.
Paths are absolute, as every production caller passes them (``named.absolute()``
in ``honored_path``, a module spec's file location, the baseline path the
detect-secrets scanner resolved). Every loop is built under ``tmp_path`` with
``os.symlink``.
"""

import os
from pathlib import Path

import pytest

from automated_security_helper.config import path_trust
from automated_security_helper.config.sandbox_grants import UNFINISHED_WALK_REASON
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

SCANNED = "scanned"
OPERATOR = "operator"


def _name_past_the_limit(directory: Path) -> str:
    """A single path component one character past the file system's name limit."""
    try:
        limit = os.pathconf(directory, "PC_NAME_MAX")
    except (OSError, ValueError, AttributeError):
        limit = 255
    return "n" * (max(limit, 255) + 1)


def _two_link_loop(base: Path) -> Path:
    first, second = base / "loop-a", base / "loop-b"
    os.symlink(second, first)
    os.symlink(first, second)
    return first


def _two_link_loop_with_relative_targets(base: Path) -> Path:
    """The loop a repository commits: each link points at its sibling by name."""
    first, second = base / "rel-a", base / "rel-b"
    os.symlink("rel-b", first)
    os.symlink("rel-a", second)
    return first


def _loop_then_parent(base: Path) -> Path:
    """The name as an operator writes it: through the loop, then back up with ``..``."""
    first, second = base / "up-a", base / "up-b"
    os.symlink(second, first)
    os.symlink(first, second)
    return first / ".." / "tool-config.yaml"


def _self_loop(base: Path) -> Path:
    link = base / "loop-self"
    os.symlink(link, link)
    return link


def _loop_in_a_parent(base: Path) -> Path:
    first, second = base / "dir-a", base / "dir-b"
    os.symlink(second, first)
    os.symlink(first, second)
    return first / "tool-config.yaml"


def _refused_name(base: Path) -> Path:
    return base / _name_past_the_limit(base) / "tool-config.yaml"


#: shape id -> (builder, where it is built: inside the scanned tree or outside it)
SHAPES = {
    "two-link-loop-outside": (_two_link_loop, OPERATOR),
    "two-link-loop-relative-outside": (_two_link_loop_with_relative_targets, OPERATOR),
    "loop-then-parent-outside": (_loop_then_parent, OPERATOR),
    "self-loop-outside": (_self_loop, OPERATOR),
    "loop-in-parent-outside": (_loop_in_a_parent, OPERATOR),
    "name-past-the-limit-outside": (_refused_name, OPERATOR),
    "two-link-loop-inside": (_two_link_loop, SCANNED),
    "loop-in-parent-inside": (_loop_in_a_parent, SCANNED),
}


def _operator_reason(path: Path, root: Path):
    return path_trust.operator_reason(path, root)


def _judged_as_the_scanned_partys(path: Path, root: Path):
    judgment = path_trust.scanned_tree_judgment(path, root)
    return judgment.verdict, judgment.decided


def _scanned_tree_reason(path: Path, root: Path):
    return path_trust.scanned_tree_reason(path, root)


def _scanned_checkout_reason(path: Path, root: Path):
    return path_trust.scanned_checkout_reason(path, root)


#: check id -> callable
CHECKS = {
    "operator-reason": _operator_reason,
    "scanned-tree-judgment": _judged_as_the_scanned_partys,
    "scanned-tree-reason": _scanned_tree_reason,
    "scanned-checkout-reason": _scanned_checkout_reason,
}

#: check id -> the start of the reason a name inside the scanned tree gets today
INSIDE_REASON_START = {
    "operator-reason": "it is inside the scanned tree at ",
    "scanned-checkout-reason": "it is inside the scanned directory ",
}

#: shapes for which ``scanned_tree_reason`` names a git checkout at the loop's own
#: path instead of the walk that stopped (strict xfail below)
CHECKOUT_REASON_SHAPES = {
    "two-link-loop-outside",
    "two-link-loop-relative-outside",
    "self-loop-outside",
    "loop-in-parent-outside",
    "name-past-the-limit-outside",
    "two-link-loop-inside",
    "loop-in-parent-inside",
}


@pytest.fixture
def layout(tmp_path):
    scanned = tmp_path / "scanned-repository"
    operator = tmp_path / "operator-files"
    scanned.mkdir()
    operator.mkdir()
    (operator / "tool-config.yaml").write_text("rules: []\n")
    return {SCANNED: scanned, OPERATOR: operator, "root": scanned}


@pytest.mark.parametrize("check_id", list(CHECKS), ids=list(CHECKS))
@pytest.mark.parametrize("shape_id", list(SHAPES), ids=list(SHAPES))
def test_a_path_that_cannot_be_resolved_is_refused_not_raised(
    layout, capture, shape_id, check_id
):
    build, where = SHAPES[shape_id]
    path = build(layout[where])
    root = layout["root"]

    # An uncaught OSError or RuntimeError out of the check is the defect.
    answer = CHECKS[check_id](path, root)

    outside = where == OPERATOR
    if check_id == "scanned-tree-judgment":
        verdict, decided = answer
        # Fail closed: the scanned party's, and when the walk never decided it
        # the judgment says so (a sentence about it must not claim a location).
        assert verdict is True, f"{check_id} cleared {path}"
        assert decided is (not outside), (
            f"{check_id}: decided={decided} for a name resolved from {where}"
        )
    elif check_id == "scanned-tree-reason":
        # The refusal is pinned here; the wording of its reason is pinned below.
        assert answer is not None, f"{check_id} cleared {path}"
        return
    else:
        assert answer is not None, f"{check_id} cleared {path}"
        if outside:
            # The reason names the resolve failure.
            assert answer == UNFINISHED_WALK_REASON, answer
        else:
            start = INSIDE_REASON_START[check_id]
            assert answer.startswith(start), answer
    if outside:
        # The walk that stopped is reported to the operator by the name it stopped at.
        assert_ash_warning_naming(capture, "link walk", path.as_posix())
    else:
        assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "shape_id",
    [
        pytest.param(
            shape_id,
            marks=pytest.mark.xfail(
                strict=True,
                raises=AssertionError,
                reason=(
                    "a symlink loop is reported as a git checkout instead of an "
                    "unfinished walk; fix pending"
                ),
            ),
        )
        if shape_id in CHECKOUT_REASON_SHAPES
        else shape_id
        for shape_id in SHAPES
    ],
    ids=list(SHAPES),
)
def test_a_loop_is_reported_as_an_unfinished_walk_not_as_a_checkout(
    layout, capture, shape_id
):
    """What ``scanned_tree_reason`` should say about a name it cannot resolve."""
    build, where = SHAPES[shape_id]
    path = build(layout[where])

    answer = path_trust.scanned_tree_reason(path, layout["root"])

    assert answer is not None, f"scanned-tree-reason cleared {path}"
    assert not answer.startswith("it is inside the git checkout"), answer
    if where == OPERATOR:
        assert answer == UNFINISHED_WALK_REASON, answer
        assert_ash_warning_naming(capture, "link walk", path.as_posix())
    else:
        assert_no_ash_warning(capture)


@pytest.mark.parametrize("check_id", list(CHECKS), ids=list(CHECKS))
def test_a_sibling_file_beside_the_loops_is_still_judged_normally(
    layout, capture, check_id
):
    """The control: the file next to the loops is the operator's, and every check says so."""
    for build, where in SHAPES.values():
        if where == OPERATOR:
            build(layout[where])
    sibling = layout[OPERATOR] / "tool-config.yaml"

    answer = CHECKS[check_id](sibling, layout["root"])

    if check_id == "scanned-tree-judgment":
        assert answer == (False, True)
    else:
        assert answer is None, answer
    assert_no_ash_warning(capture)
