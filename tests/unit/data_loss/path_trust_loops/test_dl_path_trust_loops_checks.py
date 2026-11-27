"""A path that resolves to a symlink loop, or to a name the system refuses, reaches
the path trust checks: each must answer with a refusal and never raise out of
config resolution. Outside the scanned tree the reason (or the judgment) says that
resolving the name stopped before it finished; inside it the reason names the tree.
A loop whose links sit on both sides of that boundary is held only to the floor:
the answer is a refusal.

The checks run here are the four that decide who wrote a tool config path:
``operator_reason`` (the guarded one, which catches ``OSError`` and
``RuntimeError`` itself) and the three that do not guard their own calls,
``scanned_tree_judgment``, ``scanned_tree_reason`` and ``scanned_checkout_reason``.
Paths are absolute, as every production caller passes them (``named.absolute()``
in ``honored_path``, a module spec's file location, the baseline path the
detect-secrets scanner resolved). Every loop is built under ``tmp_path`` with
``os.symlink``, so the module needs a platform that makes symlinks without special
rights; elsewhere it is skipped. Each shape also checks its own setup: the system
itself must refuse the path (``ELOOP`` or ``ENAMETOOLONG``) before a check runs.
"""

import errno
import os
from pathlib import Path
from typing import Callable, NamedTuple

import pytest

from automated_security_helper.config import path_trust
from automated_security_helper.config.sandbox_grants import UNFINISHED_WALK_REASON
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

# The unit tier runs on every operating system. On Windows a link to a target that
# does not exist yet is made as a file link, and making one at all needs a right
# an ordinary account may not hold, so the loops cannot be built the same way.
pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        os.name == "nt", reason="the loop shapes are built with POSIX symlinks"
    ),
]

SCANNED = "scanned"
OPERATOR = "operator"
MIXED = "mixed"


@pytest.fixture(autouse=True, scope="module")
def _symlinks_can_be_made(tmp_path_factory):
    """Skip where this process cannot make a symlink (a file system or a sandbox
    that refuses them), so the refusal is not read as a failed loop.

    Probed once for the module, with a link to a name that does not exist, in a
    directory the run's temp factory made: the probe leaves no loop behind for
    anything that walks the run's temp directory and follows links.
    """
    probe_dir = tmp_path_factory.mktemp("symlink-probe")
    try:
        os.symlink("absent", probe_dir / "probe-link")
    except (OSError, NotImplementedError, AttributeError) as error:
        pytest.skip(f"symlinks cannot be made here: {error}")


def _name_past_the_limit(directory: Path) -> str:
    """A single path component past the file system's name limit.

    ``os.pathconf`` answers -1 (or raises) when the limit is not fixed; then the
    name is 1024 characters, which every common file system refuses (255 is the
    usual ceiling for one component; some are lower), and which still leaves the
    whole path far below ``PATH_MAX`` so the refusal is for the name.
    """
    try:
        limit = os.pathconf(directory, "PC_NAME_MAX")
    except (OSError, ValueError, AttributeError):
        limit = -1
    return "n" * (limit + 1 if limit > 0 else 1024)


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


def _loop_across_the_boundary(operator: Path, scanned: Path) -> Path:
    """One link in the operator's files, the other in the scanned tree, each pointing
    at the other: the loop a repository can close from its own side."""
    first, second = operator / "cross-a", scanned / "cross-b"
    os.symlink(second, first)
    os.symlink(first, second)
    return first


class Shape(NamedTuple):
    build: Callable[[dict], Path]
    where: str
    #: the errno the system itself answers for the path (the setup check)
    errno: int


def _in(where: str, builder: Callable[[Path], Path]) -> Callable[[dict], Path]:
    return lambda layout: builder(layout[where])


#: shape id -> how it is built, where (inside the scanned tree, outside it, or
#: across the two), and the errno the system answers for it.
#:
#: There is no inside variant of ``self-loop`` or ``name-past-the-limit``: the
#: inside shapes answer from lexical containment, which comes ahead of any link
#: walk (``in_tree_reason``, ``scanned_checkout_reason``), so the shape of the
#: loop cannot change the answer, and the two inside rows below (a loop of links, a
#: loop in a parent) already stand for the kinds of name. Either could be added
#: as a row if the inside answer ever starts to depend on the walk.
SHAPES = {
    "two-link-loop-outside": Shape(
        _in(OPERATOR, _two_link_loop), OPERATOR, errno.ELOOP
    ),
    "two-link-loop-relative-outside": Shape(
        _in(OPERATOR, _two_link_loop_with_relative_targets), OPERATOR, errno.ELOOP
    ),
    "loop-then-parent-outside": Shape(
        _in(OPERATOR, _loop_then_parent), OPERATOR, errno.ELOOP
    ),
    "self-loop-outside": Shape(_in(OPERATOR, _self_loop), OPERATOR, errno.ELOOP),
    "loop-in-parent-outside": Shape(
        _in(OPERATOR, _loop_in_a_parent), OPERATOR, errno.ELOOP
    ),
    "name-past-the-limit-outside": Shape(
        _in(OPERATOR, _refused_name), OPERATOR, errno.ENAMETOOLONG
    ),
    "two-link-loop-inside": Shape(_in(SCANNED, _two_link_loop), SCANNED, errno.ELOOP),
    "loop-in-parent-inside": Shape(
        _in(SCANNED, _loop_in_a_parent), SCANNED, errno.ELOOP
    ),
    "loop-across-the-boundary": Shape(
        lambda layout: _loop_across_the_boundary(layout[OPERATOR], layout[SCANNED]),
        MIXED,
        errno.ELOOP,
    ),
}

#: shape ids whose links all sit on one side (the mixed one is held to the floor only)
ONE_SIDED_SHAPES = [
    shape_id for shape_id, shape in SHAPES.items() if shape.where != MIXED
]


def _built(shape_id: str, layout: dict) -> Path:
    """Build the shape and check that the system itself refuses the path.

    A shape that builds something the system resolves, or refuses for another
    reason, fails here as a setup failure instead of as a puzzling answer from a
    check.
    """
    shape = SHAPES[shape_id]
    path = shape.build(layout)
    try:
        os.stat(path)
    except OSError as error:
        if error.errno != shape.errno:
            pytest.fail(
                f"setup of {shape_id}: os.stat answered errno {error.errno} "
                f"({errno.errorcode.get(error.errno, '?')}), expected "
                f"{errno.errorcode.get(shape.errno, shape.errno)}"
            )
    else:
        pytest.fail(f"setup of {shape_id}: os.stat resolved {path}; no loop was built")
    return path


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

#: the start of the reason ``scanned_tree_reason`` gives today for these loops
CHECKOUT_REASON_START = "it is inside the git checkout at "


class _ReportedAsACheckout(AssertionError):
    """``scanned_tree_reason`` answered with the checkout wording for a loop.

    The one failure the strict xfail below expects: any other failure of that test
    (no refusal at all, some other wrong reason, a missing or wrong warning) is not
    this class and stays a failure.
    """


#: shapes for which ``scanned_tree_reason`` names a git checkout at the loop's own
#: path instead of the walk that stopped. The main test pins today's answer for
#: them; the strict xfail below flips when that answer changes.
CHECKOUT_REASON_SHAPES = {
    "two-link-loop-outside",
    "two-link-loop-relative-outside",
    "self-loop-outside",
    "loop-in-parent-outside",
    "name-past-the-limit-outside",
    "two-link-loop-inside",
    "loop-in-parent-inside",
}


def _assert_the_walk_is_reported(capture, path: Path) -> None:
    """The warning is about this name and says where the walk stopped.

    The product prints the name as ``Path.as_posix()`` of the absolute path, which
    is what ``path.as_posix()`` is here, so the needle is that text inside the
    sentence's own frame. The component the walk stopped at differs by shape (a link
    in the loop, or the over-long component) and is not pinned.
    """
    assert_ash_warning_naming(
        capture, f"The link walk for {path.as_posix()} stopped at "
    )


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
    where = SHAPES[shape_id].where
    path = _built(shape_id, layout)
    root = layout["root"]

    # An uncaught OSError or RuntimeError out of the check is the defect.
    answer = CHECKS[check_id](path, root)

    if where == MIXED:
        # Fail closed is the floor. The reason a loop closed from both sides gets,
        # and whether its walk counts as decided, is not pinned here: it rests on
        # how links on each side are weighed.
        if check_id == "scanned-tree-judgment":
            assert answer[0] is True, f"{check_id} cleared {path}"
        else:
            assert answer is not None, f"{check_id} cleared {path}"
        return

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
        # The refusal is pinned here, and for the shapes that get the checkout
        # wording today, that wording and the warning that goes with it. The reason
        # the walk should give instead is pinned below.
        assert answer is not None, f"{check_id} cleared {path}"
        if shape_id in CHECKOUT_REASON_SHAPES:
            assert answer.startswith(CHECKOUT_REASON_START), answer
            assert_ash_warning_naming(capture, "cannot be read")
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
        # The walk that stopped is reported to the operator.
        _assert_the_walk_is_reported(capture, path)
    else:
        assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "shape_id",
    [
        pytest.param(
            shape_id,
            marks=pytest.mark.xfail(
                strict=True,
                raises=_ReportedAsACheckout,
                reason=(
                    "a symlink loop is reported as a git checkout instead of an "
                    "unfinished walk; fix pending"
                ),
            ),
        )
        if shape_id in CHECKOUT_REASON_SHAPES
        else shape_id
        for shape_id in ONE_SIDED_SHAPES
    ],
    ids=ONE_SIDED_SHAPES,
)
def test_a_loop_is_reported_as_an_unfinished_walk_not_as_a_checkout(
    layout, capture, shape_id
):
    """What ``scanned_tree_reason`` should say about a name it cannot resolve.

    Today seven shapes get the checkout wording, which raises the one failure the
    strict xfail expects. The test passes (and the xfail flips) only when that
    wording is gone and the rest of the answer below holds.
    """
    where = SHAPES[shape_id].where
    path = _built(shape_id, layout)

    answer = path_trust.scanned_tree_reason(path, layout["root"])

    assert answer is not None, f"scanned-tree-reason cleared {path}"
    if answer.startswith(CHECKOUT_REASON_START):
        raise _ReportedAsACheckout(answer)
    if where == OPERATOR:
        assert answer == UNFINISHED_WALK_REASON, answer
        _assert_the_walk_is_reported(capture, path)
    else:
        assert_no_ash_warning(capture)


@pytest.mark.parametrize("check_id", list(CHECKS), ids=list(CHECKS))
def test_a_sibling_file_beside_the_loops_is_still_judged_normally(
    layout, capture, check_id
):
    """The control: the file next to the loops is the operator's, and every check says so."""
    for shape_id, shape in SHAPES.items():
        if shape.where != SCANNED:
            _built(shape_id, layout)
    sibling = layout[OPERATOR] / "tool-config.yaml"

    answer = CHECKS[check_id](sibling, layout["root"])

    if check_id == "scanned-tree-judgment":
        assert answer == (False, True)
    else:
        assert answer is None, answer
    assert_no_ash_warning(capture)
