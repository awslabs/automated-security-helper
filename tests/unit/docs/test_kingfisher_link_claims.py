"""The links ASH refuses for Kingfisher, as the README and the page say it.

ASH refuses a link that leaves the scanned directory for Kingfisher in two cases. The
first is a link named ``.git`` or inside a directory named ``.git``, which
Kingfisher's repository audit opens. The second does not depend on the name: ASH
checks each link that leaves the directory for the first case at every path a link to
a directory inside the directory gives it, that search is bounded (``MAX_LINK_DEPTH``
and ``MAX_REACHING_PATHS`` in ``utils/link_exclusions.py``), and a link whose search
goes over either bound is refused, since ASH cannot tell whether Kingfisher reads it.

Each claim is pinned in the two halves ``test_page_claims.py`` describes: the
sentence on its page, then the code that makes it true. The code half builds a tree
and calls ``reachable_link_refusal`` as the scanner does. It patches no constant: the
chain it builds is longer than the bound the module sets.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from tests.unit.docs.test_page_claims import (
    KINGFISHER_PLUGIN,
    REPO_ROOT,
    assert_on_page,
)

pytestmark = pytest.mark.unit

README = (
    REPO_ROOT
    / "automated_security_helper"
    / "plugin_modules"
    / "ash_kingfisher_plugins"
    / "README.md"
)

#: The sentences the README and the page say about the second refusal. The code half is
#: ``test_a_link_of_any_name_is_refused_when_the_chain_of_links_to_it_is_too_long``.
README_TWO_CASES = (
    "so ASH gives it no exclusion for one and refuses nothing for one, except in two "
    "cases. The first is a link that leaves the scanned directory and is named `.git`"
)
README_SECOND_CASE = (
    "The second is a link of any name that ASH cannot finish checking for the first. "
    "ASH checks each link that leaves the scanned directory at the path where ASH "
    "found it and at every path a link to a directory inside the scanned directory "
    "gives it, and that search follows at most `MAX_LINK_DEPTH` links in one chain "
    "and at most `MAX_REACHING_PATHS` paths in all for the scanned directory (both in "
    "`utils/link_exclusions.py`). When the search goes over either bound, ASH cannot "
    "tell whether Kingfisher reads the link, so it does not run Kingfisher on that "
    "directory, and the error names the link and the bound."
)
PAGE_TWO_EXCEPTIONS = (
    "so ASH gives it no exclusion for one and refuses nothing for one, with two "
    "exceptions. The first is a `.git` link."
)
PAGE_SECOND_EXCEPTION = (
    "The second is a link of any name that ASH cannot finish checking for the first. "
    "ASH checks each link that leaves the directory at the path where ASH found it "
    "and at every path a link to a directory inside the directory gives it, and that "
    "search follows at most `MAX_LINK_DEPTH` links in one chain and at most "
    "`MAX_REACHING_PATHS` paths in all for the directory (both in "
    "`utils/link_exclusions.py`). When the search goes over either bound, ASH cannot "
    "tell whether Kingfisher reads the link: kingfisher is then `ERROR`, the error "
    "names the link and the bound, and Kingfisher is not started. Remove or rename "
    "the links inside the directory, or exclude kingfisher for that scan."
)

#: A stand-in for the reason the scanner gives for a link its rule reads. A link
#: refused for a bound never carries a reason of that kind.
_BECAUSE = "kingfisher opens what a .git link leads to."


def _assert_in_readme(sentence: str) -> None:
    """Fail unless ``sentence`` is in the README, with whitespace collapsed."""
    text = " ".join(README.read_text(encoding="utf-8").split())
    wanted = " ".join(sentence.split())
    if wanted not in text:
        pytest.fail(
            f"{README.relative_to(REPO_ROOT).as_posix()} no longer says what this "
            "test pins. If the README changed on purpose, update the quote here and "
            f"check that the probe still tests what it now says.\n  pinned: {wanted}",
            pytrace=False,
        )


def _the_code_has_the_names_the_sentences_cite() -> None:
    """The two constants and the module the new sentences name are in the code."""
    from automated_security_helper.utils import link_exclusions

    assert isinstance(link_exclusions.MAX_LINK_DEPTH, int)
    assert isinstance(link_exclusions.MAX_REACHING_PATHS, int)
    module = Path(link_exclusions.__file__).as_posix()
    assert module.endswith("/utils/link_exclusions.py")


def _tree_with_links_in_a_row(base: Path, links: int) -> Path:
    """A tree with a link ``d0/leak`` that leaves it and ``links`` links in a row.

    ``d<n>/l`` is a link to the directory ``d<n-1>``, so Kingfisher's rule is put to
    ``d0/leak`` and then to ``d1/l/leak``, ``d2/l/l/leak`` and on, through one more
    link at each step. No part of any of those paths is named ``.git``.
    """
    outside = base / "outside"
    outside.mkdir(parents=True)
    (outside / "file.txt").write_text("outside\n", encoding="utf-8")
    source = base / "source"
    (source / "d0").mkdir(parents=True)
    (source / "d0" / "leak").symlink_to(outside / "file.txt")
    for number in range(1, links + 1):
        (source / f"d{number}").mkdir()
        (source / f"d{number}" / "l").symlink_to(
            source / f"d{number - 1}", target_is_directory=True
        )
    return source


def _refusal_for_kingfisher(source: Path) -> str | None:
    """What ``reachable_link_refusal`` gives for ``source`` as the scanner asks it."""
    from automated_security_helper.plugin_modules.ash_kingfisher_plugins.kingfisher_scanner import (
        kingfisher_reads_link,
    )
    from automated_security_helper.utils.link_exclusions import reachable_link_refusal

    return reachable_link_refusal(
        source,
        "kingfisher",
        _BECAUSE,
        kingfisher_reads_link,
        through_directory_links=True,
    )


def test_the_readme_names_both_refusals_for_a_link_leaving_the_tree() -> None:
    """README.md (Links leaving the tree): the ``.git`` case and the bounded search.

    The paragraph says there are two cases, and that a link of any name is refused
    when the search through the links inside the directory goes over a bound.
    """
    _assert_in_readme(README_TWO_CASES)
    _assert_in_readme(README_SECOND_CASE)
    _the_code_has_the_names_the_sentences_cite()


def test_the_kingfisher_page_names_both_refusals_for_a_link_leaving_the_tree() -> None:
    """kingfisher-plugin.md (What is scanned): the ``.git`` case and the bounded search.

    The paragraph says there are two exceptions, and that a link of any name is refused
    when the search through the links inside the directory goes over a bound.
    """
    assert_on_page(KINGFISHER_PLUGIN, PAGE_TWO_EXCEPTIONS)
    assert_on_page(KINGFISHER_PLUGIN, PAGE_SECOND_EXCEPTION)
    _the_code_has_the_names_the_sentences_cite()


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_link_of_any_name_is_refused_when_the_chain_of_links_to_it_is_too_long(
    tmp_path: Path,
) -> None:
    """The second refusal the README and the page describe, through the scanner's call.

    ``d0/leak`` leaves the tree and is not named ``.git``. Links to directories inside
    the tree lead to it in a chain of more than ``MAX_LINK_DEPTH`` links, and the rule
    reads it at none of those paths, so only the bound can refuse it: the text names
    the bound and carries nothing of the ``.git`` reason. The control is the same link
    with a chain of two links, which is followed to its end and not refused.
    """
    from automated_security_helper.plugin_modules.ash_kingfisher_plugins.kingfisher_scanner import (
        kingfisher_reads_link,
    )
    from automated_security_helper.utils.link_exclusions import (
        MAX_LINK_DEPTH,
        LinkLeavingTree,
        links_leaving_target,
    )

    over_the_bound = _tree_with_links_in_a_row(tmp_path / "over", MAX_LINK_DEPTH + 2)
    within_the_bound = _tree_with_links_in_a_row(tmp_path / "within", 2)
    link = LinkLeavingTree("d0/leak", False)

    assert links_leaving_target(over_the_bound) == [link]
    assert not kingfisher_reads_link(link, over_the_bound)

    refusal = _refusal_for_kingfisher(over_the_bound)

    assert refusal is not None
    assert "'d0/leak': link leaves the scanned tree" in refusal
    bound = f"a chain of more links than ASH follows (over {MAX_LINK_DEPTH})"
    assert bound in refusal
    assert "so ASH cannot tell whether kingfisher reads it" in refusal
    assert _BECAUSE not in refusal
    assert _refusal_for_kingfisher(within_the_bound) is None
