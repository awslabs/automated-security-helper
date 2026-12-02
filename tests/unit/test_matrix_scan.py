"""The scanner collector's install, image, libc, doctest, target-kind and offline cells.

The scanners matrix says, for each scanner manifest, how its tool reaches a machine,
whether the install command manages it, whether Homebrew, Nix and the container image
carry it, which programs and prerequisites it needs, whether the docs job installs it,
and which C library its Linux downloads link. Two families sit beside it: the scan
target kinds and what each scanner does offline. Every cell is read from declared data
(the install-route reader, the operational facets, the install-package register, the
tool download table, the doctest install plan, the content database register), so
these tests do two things for each fact: they plant a value and require the cell to
follow it, and they read the real registers and require the cell to equal them.

A collector that wrote one word for every row would pass each positive test below, so
the tests also plant what must be refused (a route with no word, an asset with no
linkage reading, a target kind nobody claims, a scanner with no offline row, a cell
outside the closed vocabulary, a reason that states a license) and require a refusal
that names the thing.

The pure parts (the builders and the cell functions) need no ASH. The tests that read
the registers run in process and import ASH inside the test, as the tests of the
generator do.
"""

from __future__ import annotations

import ast
import dataclasses
import enum
import re
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
#: The six platform pairs the tool-download table publishes, in a page's order.
PAIRS = (
    "linux/amd64",
    "linux/arm64",
    "darwin/amd64",
    "darwin/arm64",
    "windows/amd64",
    "windows/arm64",
)
#: What no header, cell, note, intro or column source of these matrices may say.
NOT_STATED = re.compile(r"licen[cs]e|provenance|review|third[ _-]?party", re.IGNORECASE)
#: ``ash`` and a lower-case word: command text the model refuses unless it was read.
COMMAND_TEXT = re.compile(r"(?<![\w./-])ash(?= [a-z])")

README_HEADERS = ["Scanner", "Tier", "Install methods", "Operating systems"]
DOCS_HEADERS = [
    "Scanner",
    "Tier",
    "Loads on its own",
    "Module to list",
    "Install methods",
    "Managed by dependencies install",
    "Homebrew",
    "Nix",
    "Container image",
    "External programs",
    "Prerequisites",
    "Docs-examples install",
    "Linux x86-64",
    "Linux arm64",
    "macOS Intel",
    "macOS Apple silicon",
    "Windows x86-64",
    "Windows arm64",
    "Linux x86-64 libc",
    "Linux arm64 libc",
]
ROUTES = (
    "release_asset",
    "uv_tool",
    "ash_environment",
    "declared_commands",
    "in_process",
    "none",
)


def _script(name: str):
    """Import scripts/<name>.py by its plain name, as the scripts import each other."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return __import__(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def model():
    return _script("_support_model")


def scan():
    return _script("_matrix_scan")


def gen():
    return _script("generate_support_matrices")


def routes():
    """scripts/_install_routes.py, the module the collector reads its routes from."""
    return _script("_install_routes")


# ---------------------------------------------------------------------------
# Planted inputs
# ---------------------------------------------------------------------------


def install_facts(**overrides):
    fields = {
        "route": "uv_tool",
        "managed": False,
        "homebrew": "no",
        "nix": "no",
        "image_reason": None,
        "programs": (),
        "prerequisites": ("none",),
        "linkage": {},
    }
    fields.update(overrides)
    return scan().InstallFacts(**fields)


def doctest_facts(status="none", reason=""):
    return scan().DoctestFacts(status=status, reason=reason)


def offline_facts(**overrides):
    fields = {
        "outcome": "unchanged",
        "fetch_kind": "none",
        "fetches": (),
        "prefetch": (),
        "sandbox_network": "none",
        "databases": (),
    }
    fields.update(overrides)
    return scan().OfflineFacts(**fields)


def scanner(name, tier="supported", **overrides):
    fields = {
        "name": name,
        "tier": tier,
        "superseded_by": None,
        "loads_unnamed": True,
        "plugin_module": "automated_security_helper.plugin_modules.ash_builtin",
        "provisionable": (),
        "refusals": {"Linux": None, "Darwin": None, "Windows": None},
        "enabled": {"Linux": True, "Darwin": True, "Windows": True},
        "page": None,
        "install": install_facts(),
        "doctest": doctest_facts(),
        "offline": offline_facts(),
        "targets": ("source_code",),
    }
    fields.update(overrides)
    return scan().ScannerInput(**fields)


def rows_by_key(matrix):
    return {row.key: row for row in matrix.rows}


def texts_of(matrix):
    """Every sentence and cell a matrix would print."""
    texts = [matrix.title, matrix.intro, *matrix.notes]
    for column in matrix.columns:
        texts += [column.key, column.header, column.source]
    for row in matrix.rows:
        texts += [row.key, *row.cells.values()]
    return texts


def phrase_of(cell):
    """The phrase of the closed vocabulary a state cell stands for."""
    for prefix in ("refused: ", "not in image: "):
        if cell.startswith(prefix):
            return f"{prefix}<reason>"
    return cell


# ---------------------------------------------------------------------------
# The real registers, read in process
# ---------------------------------------------------------------------------


def fresh_collect(docs_root=REPO_ROOT):
    """The matrices the collector returns now, by name, read again so a plant shows."""
    m, s = model(), scan()
    matrices = s.COLLECTOR.collect(m.CollectContext(docs_root=docs_root))
    return {matrix.name: matrix for matrix in matrices}


_COLLECTED: dict = {}


def collected():
    """The matrices of the unplanted registers, read once for tests that only look."""
    if "matrices" not in _COLLECTED:
        _COLLECTED["matrices"] = fresh_collect()
    return _COLLECTED["matrices"]


def live_registers():
    return routes().Registers.read()


def manifest_named(regs, name):
    return next(manifest for manifest in regs.manifests if manifest.name == name)


# ---------------------------------------------------------------------------
# The scanners matrix: columns and views
# ---------------------------------------------------------------------------


def test_the_scanners_matrix_declares_the_install_and_libc_columns_in_both_views():
    m, s = model(), scan()
    matrix = s.scanner_matrix([scanner("bandit")])
    assert [c.header for c in matrix.columns_in(m.README)] == README_HEADERS
    assert [c.header for c in matrix.columns_in(m.DOCS)] == DOCS_HEADERS
    assert len(matrix.columns_in(m.README)) <= m.README_MAX_COLUMNS


def test_the_new_scanner_columns_are_in_the_docs_view_only():
    m, s = model(), scan()
    matrix = s.scanner_matrix([scanner("bandit")])
    for key in (
        "managed",
        "homebrew",
        "nix",
        "image",
        "programs",
        "prerequisites",
        "doctest",
        "libc_x86_64",
        "libc_arm64",
    ):
        (column,) = [c for c in matrix.columns if c.key == key]
        assert column.views == frozenset({m.DOCS}), key


# ---------------------------------------------------------------------------
# Install methods
# ---------------------------------------------------------------------------


def test_the_route_words_are_the_ones_a_reader_sees():
    s = scan()
    assert s.ROUTE_WORDS == {
        "release_asset": "pinned binary that ASH downloads",
        "uv_tool": "Python tool run with uv",
        "ash_environment": "PyPI package",
        "declared_commands": "install commands the plugin declares",
        "in_process": "built into ASH",
        "none": "you install it yourself",
    }
    assert len(set(s.ROUTE_WORDS.values())) == len(s.ROUTE_WORDS)


@pytest.mark.parametrize("route", ROUTES)
def test_the_install_cell_is_the_word_of_the_declared_route(route):
    s = scan()
    matrix = s.scanner_matrix([scanner("a", install=install_facts(route=route))])
    assert rows_by_key(matrix)["a"].cells["install"] == s.ROUTE_WORDS[route]


def test_a_route_with_no_word_is_refused_naming_the_scanner_and_the_route():
    m, s = model(), scan()
    planted = scanner("x", install=install_facts(route="teleport"))
    with pytest.raises(m.ModelError, match=r"'x'.*'teleport'.*route word"):
        s.scanner_matrix([planted])


@pytest.mark.parametrize(
    ("overrides", "key", "expected"),
    [
        ({"managed": True}, "managed", "yes"),
        ({"managed": False}, "managed", "no"),
        ({"homebrew": "yes"}, "homebrew", "yes"),
        ({"homebrew": "hint only"}, "homebrew", "hint only"),
        ({"nix": "not declared"}, "nix", "not declared"),
        ({"programs": ()}, "programs", "none"),
        ({"programs": ("node", "npm")}, "programs", "`node`, `npm`"),
        ({"prerequisites": ("none",)}, "prerequisites", "none"),
        (
            {"prerequisites": ("template", "node_runtime")},
            "prerequisites",
            "template, Node.js runtime",
        ),
        ({"prerequisites": ("git_checkout",)}, "prerequisites", "git checkout"),
        ({"image_reason": None}, "image", "in image"),
        (
            {"image_reason": "the CLI is yours"},
            "image",
            "not in image: the CLI is yours",
        ),
        (
            {"image_reason": "two   spaces\nand a break"},
            "image",
            "not in image: two spaces and a break",
        ),
    ],
)
def test_each_install_cell_is_the_planted_fact_in_its_words(overrides, key, expected):
    matrix = scan().scanner_matrix([scanner("a", install=install_facts(**overrides))])
    assert rows_by_key(matrix)["a"].cells[key] == expected


def test_a_managed_fact_that_is_not_a_yes_or_no_is_refused():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'a'.*managed"):
        s.scanner_matrix([scanner("a", install=install_facts(managed="yes"))])


def test_a_prerequisite_with_no_word_is_refused_naming_it():
    m, s = model(), scan()
    planted = scanner("a", install=install_facts(prerequisites=("a_crystal_ball",)))
    with pytest.raises(m.ModelError, match=r"'a'.*a_crystal_ball"):
        s.scanner_matrix([planted])


def test_a_scanner_with_no_install_facts_is_refused_naming_it():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'a'.*install"):
        s.scanner_matrix([scanner("a", install=None)])


@pytest.mark.parametrize(
    ("column", "value"), [("homebrew", "maybe"), ("nix", "sometimes")]
)
def test_a_planted_package_state_outside_the_vocabulary_is_refused_naming_the_column(
    column, value
):
    m, s = model(), scan()
    planted = scanner("a", install=install_facts(**{column: value}))
    with pytest.raises(m.ModelError, match=rf"row 'a', column '{column}'.*{value}"):
        s.scanner_matrix([planted])


@pytest.mark.parametrize(
    "reason",
    [
        "it has a | pipe",
        "it has a `code span`",
        "it has an <angle> bracket",
        "its license is unclear",
    ],
)
def test_an_image_reason_a_state_cell_cannot_hold_is_refused_naming_the_column(reason):
    m, s = model(), scan()
    planted = scanner("a", install=install_facts(image_reason=reason))
    with pytest.raises(m.ModelError, match=r"row 'a', column 'image'"):
        s.scanner_matrix([planted])


# ---------------------------------------------------------------------------
# libc
# ---------------------------------------------------------------------------


def test_the_libc_cells_are_the_linkage_read_for_each_linux_asset():
    s = scan()
    matrix = s.scanner_matrix(
        [
            scanner(
                "split",
                provisionable=PAIRS,
                install=install_facts(
                    route="release_asset",
                    linkage={"linux/amd64": "static", "linux/arm64": "glibc"},
                ),
            ),
            scanner(
                "unread",
                provisionable=PAIRS,
                install=install_facts(
                    route="release_asset",
                    linkage={"linux/amd64": "unread", "linux/arm64": "unread"},
                ),
            ),
            scanner(
                "musl",
                provisionable=PAIRS[:5],
                install=install_facts(
                    route="release_asset",
                    linkage={"linux/amd64": "musl", "linux/arm64": "musl"},
                ),
            ),
        ]
    )
    rows = rows_by_key(matrix)

    def libc(name):
        cells = rows[name].cells
        return cells["libc_x86_64"], cells["libc_arm64"]

    assert libc("split") == ("static", "glibc")
    assert libc("unread") == ("unread", "unread")
    assert libc("musl") == ("musl", "musl")


def test_a_scanner_whose_tool_is_not_downloaded_is_not_measured_for_libc():
    matrix = scan().scanner_matrix([scanner("pypi-tool")])
    cells = rows_by_key(matrix)["pypi-tool"].cells
    assert cells["libc_x86_64"] == cells["libc_arm64"] == "not measured"


def test_a_linux_pair_the_release_has_no_build_for_reads_no_asset():
    matrix = scan().scanner_matrix(
        [
            scanner(
                "windows-only",
                provisionable=PAIRS[4:],
                install=install_facts(route="release_asset"),
            ),
            scanner(
                "arm-only",
                provisionable=("linux/arm64",),
                install=install_facts(
                    route="release_asset", linkage={"linux/arm64": "glibc"}
                ),
            ),
        ]
    )
    rows = rows_by_key(matrix)
    assert rows["windows-only"].cells["libc_x86_64"] == "no asset"
    assert rows["windows-only"].cells["libc_arm64"] == "no asset"
    assert rows["arm-only"].cells["libc_x86_64"] == "no asset"
    assert rows["arm-only"].cells["libc_arm64"] == "glibc"


def test_a_linux_asset_with_no_linkage_reading_is_refused_naming_the_pair():
    m, s = model(), scan()
    planted = scanner(
        "a",
        provisionable=PAIRS,
        install=install_facts(route="release_asset", linkage={"linux/amd64": "static"}),
    )
    with pytest.raises(m.ModelError, match=r"'a'.*linux/arm64"):
        s.scanner_matrix([planted])


def test_a_linkage_word_outside_the_vocabulary_is_refused_naming_the_column():
    m, s = model(), scan()
    planted = scanner(
        "a",
        provisionable=PAIRS,
        install=install_facts(
            route="release_asset",
            linkage={"linux/amd64": "gnu", "linux/arm64": "static"},
        ),
    )
    with pytest.raises(m.ModelError, match=r"column 'libc_x86_64'.*gnu"):
        s.scanner_matrix([planted])


# ---------------------------------------------------------------------------
# The doctest column
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "reason", "expected"),
    [
        ("install", "", "installed in docs-examples"),
        ("exempt", "no install path", "exempt: no install path"),
        ("exempt", "two   spaces\nand a break", "exempt: two spaces and a break"),
        ("held", "a private reason", "held for a maintainer decision"),
        ("nothing", "it runs inside ASH", "nothing to install"),
        ("none", "", "not in the install plan"),
    ],
)
def test_the_doctest_cell_is_the_plan_status_in_its_words(status, reason, expected):
    matrix = scan().scanner_matrix(
        [scanner("a", doctest=doctest_facts(status, reason))]
    )
    assert rows_by_key(matrix)["a"].cells["doctest"] == expected


def test_a_held_scanner_shows_no_reason_anywhere():
    matrix = scan().scanner_matrix(
        [scanner("a", doctest=doctest_facts("held", "a private reason"))]
    )
    assert not any("a private reason" in text for text in texts_of(matrix))


def test_the_five_doctest_classes_are_five_distinct_cells():
    s = scan()
    cells = {
        s.scanner_matrix([scanner("a", doctest=doctest_facts(status, "r"))])
        .rows[0]
        .cells["doctest"]
        for status in ("install", "exempt", "held", "nothing", "none")
    }
    assert len(cells) == 5


def test_an_exempt_scanner_with_no_reason_is_refused():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'a'.*no reason"):
        s.scanner_matrix([scanner("a", doctest=doctest_facts("exempt", ""))])


def test_a_doctest_status_with_no_word_is_refused_naming_it():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'a'.*'bogus'"):
        s.scanner_matrix([scanner("a", doctest=doctest_facts("bogus", ""))])


def test_an_exempt_reason_that_states_a_license_is_refused():
    m, s = model(), scan()
    planted = scanner(
        "a", doctest=doctest_facts("exempt", "its license has not been cleared")
    )
    with pytest.raises(m.ModelError, match="license"):
        s.scanner_matrix([planted])


# ---------------------------------------------------------------------------
# Notes and wording
# ---------------------------------------------------------------------------


def test_every_phrase_the_new_columns_use_is_explained_in_the_notes():
    s = scan()
    matrix = s.scanner_matrix(
        [
            scanner(
                "a",
                provisionable=PAIRS[:5],
                install=install_facts(
                    route="release_asset",
                    managed=True,
                    homebrew="yes",
                    nix="hint only",
                    linkage={"linux/amd64": "static", "linux/arm64": "glibc"},
                ),
            ),
            scanner(
                "b",
                provisionable=PAIRS,
                install=install_facts(
                    homebrew="not declared",
                    nix="no",
                    image_reason="the CLI is yours",
                    linkage={"linux/amd64": "musl", "linux/arm64": "unread"},
                ),
            ),
        ]
    )
    used = {
        phrase_of(row.cells[column.key])
        for row in matrix.rows
        for column in matrix.columns
        if column.kind == "state"
    }
    assert {
        "yes",
        "no",
        "hint only",
        "not declared",
        "in image",
        "not in image: <reason>",
        "static",
        "glibc",
        "musl",
        "unread",
    } <= used
    notes = "\n".join(matrix.notes)
    for phrase in sorted(used):
        assert f"`{phrase}`" in notes, phrase


def test_no_header_cell_note_intro_or_source_names_a_license_a_review_or_a_command():
    s = scan()
    inputs = [
        scanner(
            "a",
            provisionable=PAIRS,
            install=install_facts(
                route="release_asset",
                managed=True,
                homebrew="yes",
                nix="hint only",
                programs=("node",),
                prerequisites=("lockfile", "auth_token"),
                image_reason="the CLI is yours",
                linkage={"linux/amd64": "static", "linux/arm64": "musl"},
            ),
            doctest=doctest_facts("exempt", "no install path"),
            offline=offline_facts(
                outcome="degraded",
                fetch_kind="content_fetch",
                fetches=("vuln_db",),
                prefetch=("ci_cache",),
                sandbox_network="online",
                databases=(("grype-db", 432000),),
            ),
        ),
        scanner("b", doctest=doctest_facts("held", "a private reason")),
    ]
    matrices = [
        s.scanner_matrix(inputs),
        s.target_kind_matrix(
            inputs, ("source_code", "sbom_document"), {"sbom_document": "no reader"}
        ),
        s.offline_matrix(inputs),
    ]
    for matrix in matrices:
        for text in texts_of(matrix):
            assert not NOT_STATED.search(text), (matrix.name, text)
            assert not COMMAND_TEXT.search(text), (matrix.name, text)


# ---------------------------------------------------------------------------
# Target kinds
# ---------------------------------------------------------------------------

KINDS = ("source_code", "iac_terraform", "secrets_git_history", "planted_kind")
UNCLAIMED = {
    "secrets_git_history": "gitleaks runs `dir` mode only, so no scanner reads history",
    "planted_kind": "a planted reason",
}


def test_the_target_kinds_family_declares_both_views():
    m, s = model(), scan()
    matrix = s.target_kind_matrix([scanner("a")], ("source_code",), {})
    assert matrix.name == "target-kinds"
    assert [c.header for c in matrix.columns_in(m.README)] == [
        "Target kind",
        "Scanners",
    ]
    assert [c.header for c in matrix.columns_in(m.DOCS)] == [
        "Target kind",
        "Scanned by a scanner",
        "Scanners",
    ]


def test_a_target_kind_row_lists_its_scanners_and_an_unclaimed_one_its_reason():
    s = scan()
    matrix = s.target_kind_matrix(
        [
            scanner("b", targets=("source_code", "iac_terraform")),
            scanner("a", targets=("source_code",)),
        ],
        KINDS,
        UNCLAIMED,
    )
    rows = rows_by_key(matrix)
    assert [row.key for row in matrix.rows] == [
        "source-code",
        "iac-terraform",
        "secrets-git-history",
        "planted-kind",
    ]
    assert matrix.members == frozenset(rows)
    assert dict(rows["source-code"].cells) == {
        "kind": "source-code",
        "claimed": "yes",
        "scanners": "`a`, `b`",
    }
    assert rows["iac-terraform"].cells["scanners"] == "`b`"
    assert rows["secrets-git-history"].cells["claimed"] == "no"
    assert rows["secrets-git-history"].cells["scanners"] == (
        "none: gitleaks runs `dir` mode only, so no scanner reads history"
    )
    assert rows["planted-kind"].cells["scanners"] == "none: a planted reason"


def test_a_planted_target_kind_nobody_claims_and_nobody_lists_is_refused():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'planted_kind'.*neither"):
        s.target_kind_matrix(
            [scanner("a", targets=("source_code",))],
            ("source_code", "planted_kind"),
            {},
        )


def test_a_target_kind_that_is_claimed_and_also_unclaimed_is_refused():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'source_code'.*also listed as unclaimed"):
        s.target_kind_matrix(
            [scanner("a", targets=("source_code",))],
            ("source_code",),
            {"source_code": "a reason"},
        )


def test_a_scanner_that_lists_a_kind_the_register_does_not_have_is_refused():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'a'.*'nope'"):
        s.target_kind_matrix(
            [scanner("a", targets=("source_code", "nope"))], ("source_code",), {}
        )


def test_an_unclaimed_reason_that_states_a_license_is_refused():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match="license"):
        s.target_kind_matrix(
            [scanner("a")],
            ("source_code", "planted_kind"),
            {"planted_kind": "its license forbids it"},
        )


# ---------------------------------------------------------------------------
# Offline behavior
# ---------------------------------------------------------------------------


def test_the_offline_family_declares_both_views():
    m, s = model(), scan()
    matrix = s.offline_matrix([scanner("a")])
    assert matrix.name == "offline-behavior"
    assert [c.header for c in matrix.columns_in(m.README)] == [
        "Scanner",
        "Offline run",
        "Network use",
    ]
    assert [c.header for c in matrix.columns_in(m.DOCS)] == [
        "Scanner",
        "Offline run",
        "Network use",
        "Fetches",
        "Prefetch",
        "Sandbox network",
        "Content database and age bound",
    ]


def test_the_offline_cells_are_the_declared_facts_in_their_words():
    s = scan()
    matrix = s.offline_matrix(
        [
            scanner(
                "grype-like",
                offline=offline_facts(
                    outcome="degraded",
                    fetch_kind="content_fetch",
                    fetches=("vuln_db",),
                    prefetch=("image_build", "content_db_refresh"),
                    sandbox_network="online",
                    databases=(("grype-db", 432000),),
                ),
            ),
            scanner(
                "npm-like",
                offline=offline_facts(
                    outcome="not_run",
                    fetch_kind="content_fetch",
                    fetches=("advisory_feed", "package_metadata"),
                    sandbox_network="verifying",
                ),
            ),
            scanner("quiet"),
        ]
    )
    rows = rows_by_key(matrix)
    assert dict(rows["grype-like"].cells) == {
        "scanner": "grype-like",
        "offline": "degraded",
        "network": "content fetch",
        "fetches": "vulnerability database",
        "prefetch": "image build, database refresh",
        "sandbox": "online only",
        "database": "`grype-db` (120 hours)",
    }
    assert dict(rows["npm-like"].cells) == {
        "scanner": "npm-like",
        "offline": "does not run",
        "network": "content fetch",
        "fetches": "advisory feed, package metadata",
        "prefetch": "none",
        "sandbox": "operator grant",
        "database": "none",
    }
    assert dict(rows["quiet"].cells) == {
        "scanner": "quiet",
        "offline": "unchanged",
        "network": "none",
        "fetches": "none",
        "prefetch": "none",
        "sandbox": "none",
        "database": "none",
    }


def test_the_offline_rows_follow_the_scanners_and_keep_their_own_anchors():
    s = scan()
    inputs = [
        scanner("zed"),
        scanner("old", tier="deprecated", superseded_by="zed"),
        scanner("alpha-one", tier="alpha", loads_unnamed=False),
        scanner("abc", page="docs/content/docs/plugins/builtin/abc.md"),
    ]
    offline = s.offline_matrix(inputs)
    scanners = s.scanner_matrix(inputs)
    assert [row.key for row in offline.rows] == [row.key for row in scanners.rows]
    assert offline.members == scanners.members
    rows = rows_by_key(offline)
    assert rows["abc"].anchor == "offline-abc"
    assert rows["abc"].page == "docs/content/docs/plugins/builtin/abc.md"
    assert rows["zed"].page is None


def test_a_scanner_with_no_offline_row_is_refused_naming_it():
    m, s = model(), scan()
    with pytest.raises(m.ModelError, match=r"'a'.*no offline"):
        s.offline_matrix([scanner("a", offline=None)])


@pytest.mark.parametrize(
    ("seconds", "words"),
    [
        (3600, "1 hour"),
        (86400, "24 hours"),
        (90000, "25 hours"),
        (432000, "120 hours"),
        (604800, "7 days"),
        (2592000, "30 days"),
        (2595600, "721 hours"),
    ],
)
def test_an_age_bound_is_worded_in_hours_under_a_week_and_in_days_from_a_week(
    seconds, words
):
    assert scan().bound_words(seconds) == words


@pytest.mark.parametrize("seconds", [0, -3600, 1800, 3601])
def test_an_age_bound_that_is_not_a_whole_number_of_hours_is_refused(seconds):
    with pytest.raises(model().ModelError, match="whole number of hours"):
        scan().bound_words(seconds)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("outcome", "sometimes"),
        ("fetch_kind", "everything"),
        ("sandbox_network", "wide open"),
    ],
)
def test_an_offline_word_the_tables_do_not_have_is_refused_naming_it(field, value):
    m, s = model(), scan()
    planted = scanner("a", offline=offline_facts(**{field: value}))
    with pytest.raises(m.ModelError, match=rf"'a'.*'{value}'"):
        s.offline_matrix([planted])


def test_a_fetched_artifact_the_tables_do_not_have_is_refused_naming_it():
    m, s = model(), scan()
    planted = scanner(
        "a",
        offline=offline_facts(fetch_kind="content_fetch", fetches=("moon_rocks",)),
    )
    with pytest.raises(m.ModelError, match=r"'a'.*'moon_rocks'"):
        s.offline_matrix([planted])


# ---------------------------------------------------------------------------
# The collector holds itself to its own rules
# ---------------------------------------------------------------------------


def classifies_by_runtime_kind(source):
    """The places ``source`` names a runtime kind, or reads ``.runtime.kind``."""
    banned = {"RuntimeKind", "runtime_kind", "RUNTIME_ROUTES"}
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name) and node.id in banned:
            found.append(node.id)
        elif isinstance(node, ast.Attribute):
            if node.attr in banned:
                found.append(node.attr)
            if (
                node.attr == "kind"
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == "runtime"
            ):
                found.append("runtime.kind")
        elif isinstance(node, ast.arg) and node.arg in banned:
            found.append(node.arg)
        elif isinstance(node, ast.keyword) and node.arg in banned:
            found.append(node.arg)
        elif isinstance(node, ast.ImportFrom):
            found += [alias.name for alias in node.names if alias.name in banned]
    return found


def test_the_runtime_kind_detector_flags_a_planted_classification():
    assert classifies_by_runtime_kind("x = facet.runtime.kind") == ["runtime.kind"]
    assert classifies_by_runtime_kind("word = RUNTIME_ROUTES[kind]") == [
        "RUNTIME_ROUTES"
    ]
    assert classifies_by_runtime_kind("ScannerInput(runtime_kind='x')") == [
        "runtime_kind"
    ]
    assert classifies_by_runtime_kind("key = facet.runtime.tool_versions_key") == []


def test_the_collector_never_classifies_a_scanner_by_its_runtime_kind():
    source = (SCRIPTS / "_matrix_scan.py").read_text(encoding="utf-8")
    assert classifies_by_runtime_kind(source) == []


def top_level_imports(source):
    names = set()
    for node in ast.parse(source).body:
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_the_import_reader_flags_a_planted_top_level_import():
    planted = "import os\nfrom automated_security_helper import x\n"
    assert top_level_imports(planted) == {"os", "automated_security_helper"}
    assert top_level_imports("def f():\n    import _install_routes\n") == set()


def test_the_collector_imports_neither_ash_nor_the_route_reader_at_load_time():
    source = (SCRIPTS / "_matrix_scan.py").read_text(encoding="utf-8")
    loaded = top_level_imports(source)
    assert not {name for name in loaded if name.startswith("automated_security_helper")}
    assert not loaded & {
        "_install_routes",
        "_plugin_reference",
        "generate_scanner_reference",
    }


# ---------------------------------------------------------------------------
# The word tables cover their enums
# ---------------------------------------------------------------------------


def test_every_word_table_covers_exactly_the_values_of_its_enum():
    from automated_security_helper.base import scanner_operational_facets as opsf
    from automated_security_helper.utils.tool_downloads import Linkage

    s, r = scan(), routes()

    def values(enum_class):
        return {member.value for member in enum_class}

    assert set(s.ROUTE_WORDS) == values(r.Route)
    assert set(s.PREREQUISITE_WORDS) == values(opsf.Prerequisite)
    assert set(s.OFFLINE_WORDS) == values(opsf.OfflineOutcome)
    assert set(s.FETCH_KIND_WORDS) == values(opsf.FetchKind)
    assert set(s.FETCHED_WORDS) == values(opsf.Fetched)
    assert set(s.PREFETCH_WORDS) == values(opsf.Prefetch)
    assert set(s.SANDBOX_WORDS) == values(opsf.SandboxNetwork)
    for table in (
        s.ROUTE_WORDS,
        s.PREREQUISITE_WORDS,
        s.OFFLINE_WORDS,
        s.FETCH_KIND_WORDS,
        s.FETCHED_WORDS,
        s.PREFETCH_WORDS,
        s.SANDBOX_WORDS,
    ):
        assert len(set(table.values())) == len(table)
    # The linkage words are the vocabulary's own, so a linkage the table gains is a
    # vocabulary edit.
    for linkage in Linkage:
        assert model().state_problem(linkage.value) is None, linkage


# ---------------------------------------------------------------------------
# The real registers: what the collector returns
# ---------------------------------------------------------------------------


def test_the_collector_returns_the_scanners_target_kinds_and_offline_families():
    m = model()
    matrices = collected()
    assert list(matrices) == ["scanners", "target-kinds", "offline-behavior"]
    for matrix in matrices.values():
        assert matrix.columns_in(m.README), matrix.name
        assert matrix.columns_in(m.DOCS), matrix.name
        assert len(matrix.columns_in(m.README)) <= m.README_MAX_COLUMNS, matrix.name


def test_the_collector_still_has_one_second_source_and_it_is_the_scanners_table():
    sources = scan().COLLECTOR.second_sources()
    assert [source.matrix for source in sources] == ["scanners"]


def test_the_generator_accepts_the_families_no_destination_registers():
    g, m, s = gen(), model(), scan()
    matrices = g.collect_matrices([s.COLLECTOR], m.CollectContext(docs_root=REPO_ROOT))
    assert set(matrices) == {"scanners", "target-kinds", "offline-behavior"}
    rendering = g.render_all(matrices, g.load_destinations(SCRIPTS))
    (page,) = rendering.pages.values()
    assert "Managed by dependencies install" in page
    assert "## Scanners" in page
    assert "## Target kinds" not in page
    assert "## Offline behavior" not in page


def test_the_scanners_readme_view_is_the_four_columns_it_was():
    m = model()
    matrix = collected()["scanners"]
    assert [c.header for c in matrix.columns_in(m.README)] == README_HEADERS
    assert [c.header for c in matrix.columns_in(m.DOCS)] == DOCS_HEADERS


def test_no_cell_names_a_license_a_review_or_an_unread_command_in_any_real_family():
    for matrix in collected().values():
        for text in texts_of(matrix):
            assert not NOT_STATED.search(text), (matrix.name, text)
            assert not COMMAND_TEXT.search(text), (matrix.name, text)


def test_every_real_state_cell_is_in_the_closed_vocabulary_and_explained():
    m = model()
    for matrix in collected().values():
        notes = "\n".join(matrix.notes)
        for row in matrix.rows:
            for column in matrix.columns:
                if column.kind != "state":
                    continue
                cell = row.cells[column.key]
                assert m.state_problem(cell) is None, (matrix.name, row.key, cell)
                assert f"`{phrase_of(cell)}`" in notes, (matrix.name, cell)


def test_a_cell_outside_the_vocabulary_that_the_collector_writes_is_refused(
    monkeypatch,
):
    m, s = model(), scan()
    real = s.read_install_facts

    def read_install_facts(manifest, regs):
        facts = real(manifest, regs)
        if manifest.name == "bandit":
            return dataclasses.replace(facts, nix="maybe")
        return facts

    monkeypatch.setattr(s, "read_install_facts", read_install_facts)
    with pytest.raises(m.ModelError, match=r"'bandit'.*column 'nix'.*maybe"):
        fresh_collect()


# --- install routes -------------------------------------------------------------


def test_the_install_cell_of_every_manifest_is_the_word_of_its_install_route():
    s, r = scan(), routes()
    expected = {row.scanner: row.route.value for row in r.routes(live_registers())}
    rows = rows_by_key(collected()["scanners"])
    assert set(rows) == set(expected)
    assert len(expected) >= 23
    for name, route in expected.items():
        assert rows[name].cells["install"] == s.ROUTE_WORDS[route], name
    # A collector that wrote one word for every row would pass the loop above only if
    # every route were the same, which they are not.
    assert len({row.cells["install"] for row in rows.values()}) >= 4


def test_the_install_route_of_a_few_real_scanners_is_pinned():
    s = scan()
    rows = rows_by_key(collected()["scanners"])
    assert rows["trivy"].cells["install"] == s.ROUTE_WORDS["release_asset"]
    assert rows["bandit"].cells["install"] == s.ROUTE_WORDS["uv_tool"]
    assert rows["cdk-nag"].cells["install"] == s.ROUTE_WORDS["in_process"]
    assert rows["snyk-code"].cells["install"] == s.ROUTE_WORDS["none"]


def test_a_monkeypatched_route_changes_the_cell(monkeypatch):
    s, r = scan(), routes()
    real = r.route_for

    def route_for(name, regs=None, **kwargs):
        row = real(name, regs, **kwargs)
        if name == "bandit":
            return dataclasses.replace(row, route=r.Route.IN_PROCESS)
        return row

    monkeypatch.setattr(r, "route_for", route_for)
    rows = rows_by_key(fresh_collect()["scanners"])
    assert rows["bandit"].cells["install"] == s.ROUTE_WORDS["in_process"]
    assert rows["checkov"].cells["install"] == s.ROUTE_WORDS["uv_tool"]


def test_a_user_installed_cli_that_declares_install_commands_has_a_route():
    s, r = scan(), routes()
    regs = live_registers()
    snyk = manifest_named(regs, "snyk-code")
    before = s.read_install_facts(snyk, regs)
    assert (before.route, before.managed) == ("none", False)

    real = regs.declared_on

    def declared_on(manifest):
        return ("linux/amd64",) if manifest.name == "snyk-code" else real(manifest)

    planted = dataclasses.replace(regs, declared_on=declared_on)
    after = s.read_install_facts(snyk, planted)
    assert (after.route, after.managed) == ("declared_commands", True)
    assert r.route_for("snyk-code", planted).route is r.Route.DECLARED_COMMANDS
    matrix = s.scanner_matrix([scanner("snyk-like", install=after)])
    cell = rows_by_key(matrix)["snyk-like"].cells["install"]
    assert cell == s.ROUTE_WORDS["declared_commands"]


def test_a_scanner_is_managed_when_its_route_is_a_release_or_declared_commands():
    s = scan()
    regs = live_registers()
    for name in ("trivy", "cfn-nag"):
        assert s.read_install_facts(manifest_named(regs, name), regs).managed, name
    for name in ("bandit", "cdk-nag", "npm-audit"):
        assert not s.read_install_facts(manifest_named(regs, name), regs).managed, name


def test_the_managed_routes_are_the_two_the_dependencies_install_command_sets_up():
    s = scan()
    assert s.MANAGED_ROUTES == frozenset({"release_asset", "declared_commands"})
    assert s.MANAGED_ROUTES <= set(s.ROUTE_WORDS)


@pytest.mark.parametrize("route", ROUTES)
def test_a_planted_route_decides_the_managed_fact(monkeypatch, route):
    s, r = scan(), routes()
    real = r.route_for

    def route_for(name, regs=None, **kwargs):
        return dataclasses.replace(real(name, regs, **kwargs), route=r.Route(route))

    monkeypatch.setattr(r, "route_for", route_for)
    regs = live_registers()
    facts = s.read_install_facts(manifest_named(regs, "bandit"), regs)
    assert facts.route == route
    assert facts.managed == (route in ("release_asset", "declared_commands"))


def test_the_managed_cells_of_the_built_in_scanners_are_the_set_the_ci_guides_install():
    pinned = set(_script("verify_docs_freshness").MANAGED_TOOLS_PINNED)
    not_managed = set(_script("generate_plugin_data_partial").NOT_MANAGED)
    rows = rows_by_key(collected()["scanners"])
    built_in = {name for name, row in rows.items() if row.cells["loads"] == "yes"}
    managed = {name for name in built_in if rows[name].cells["managed"] == "yes"}
    assert managed == pinned
    assert built_in - managed == not_managed


def test_a_scanner_is_managed_exactly_when_its_plugin_declares_a_custom_install_table():
    r = routes()
    rows = rows_by_key(collected()["scanners"])
    for manifest in live_registers().manifests:
        with r.described_scanner(manifest) as instance:
            table = getattr(instance, "custom_install_commands", None) or {}
            # A plugin may declare packages instead (secretlint's npm packages), and
            # get_installation_commands renders them as install commands too.
            packages = getattr(instance, "dependencies", None) or {}
        declares = any(
            commands for per_arch in table.values() for commands in per_arch.values()
        )
        lists_packages = any(
            listed for per_arch in packages.values() for listed in per_arch.values()
        )
        cell = rows[manifest.name].cells["managed"]
        assert cell == ("yes" if declares or lists_packages else "no"), manifest.name


# --- package managers, programs and prerequisites -------------------------------


def test_the_homebrew_and_nix_cells_are_the_install_package_register_rows():
    from automated_security_helper.base.install_package_facets import (
        install_package_facet,
    )

    regs = live_registers()
    rows = rows_by_key(collected()["scanners"])
    states = set()
    for manifest in regs.manifests:
        facet = regs.facets[manifest.name]
        tool = facet.runtime.tool_versions_key or manifest.name
        package = install_package_facet(tool)
        for key, ecosystem in (("homebrew", "brew"), ("nix", "nix")):
            if package is None:
                expected = "not declared"
            else:
                found = [row for row in package.rows if row.ecosystem == ecosystem]
                if not found:
                    expected = "no"
                else:
                    expected = "hint only" if all(r.hint_only for r in found) else "yes"
            assert rows[manifest.name].cells[key] == expected, (manifest.name, key)
            states.add(expected)
    assert {"yes", "no", "not declared"} <= states
    cells = rows["opengrep"].cells
    assert (cells["homebrew"], cells["nix"]) == ("no", "yes")
    cells = rows["checkov"].cells
    assert (cells["homebrew"], cells["nix"]) == ("yes", "yes")


def test_a_hint_only_row_reads_hint_only(monkeypatch):
    import automated_security_helper.base.install_package_facets as packages

    s = scan()
    facet = packages.INSTALL_PACKAGE_FACETS["checkov"]
    hint = tuple(dataclasses.replace(row, hint_only=True) for row in facet.rows)
    planted = dataclasses.replace(facet, rows=hint)
    monkeypatch.setitem(packages.INSTALL_PACKAGE_FACETS, "checkov", planted)
    regs = live_registers()
    facts = s.read_install_facts(manifest_named(regs, "checkov"), regs)
    assert (facts.homebrew, facts.nix) == ("hint only", "hint only")


def test_the_programs_and_prerequisites_cells_are_the_runtime_and_prerequisites_rows():
    s = scan()
    regs = live_registers()
    rows = rows_by_key(collected()["scanners"])
    for manifest in regs.manifests:
        facet = regs.facets[manifest.name]
        programs = ", ".join(f"`{p}`" for p in facet.runtime.external_programs)
        prerequisites = ", ".join(
            s.PREREQUISITE_WORDS[kind.value] for kind in facet.prerequisites.kinds
        )
        cells = rows[manifest.name].cells
        assert cells["programs"] == (programs or "none"), manifest.name
        assert cells["prerequisites"] == prerequisites, manifest.name
    assert rows["npm-audit"].cells["programs"] == "`node`, `npm`, `yarn`, `pnpm`"
    assert rows["snyk-code"].cells["prerequisites"] == "auth token"


# --- container image ------------------------------------------------------------


def test_the_image_cell_of_every_scanner_is_its_image_row():
    from automated_security_helper.base import scanner_operational_facets as opsf

    regs = live_registers()
    rows = rows_by_key(collected()["scanners"])
    cells = set()
    for manifest in regs.manifests:
        image = regs.facets[manifest.name].image
        if image.route is opsf.ImageRoute.NOT_IN_IMAGE:
            expected = f"not in image: {' '.join(image.reason.split())}"
        else:
            expected = "in image"
        assert rows[manifest.name].cells["image"] == expected, manifest.name
        cells.add(expected)
    assert "in image" in cells
    assert any(cell.startswith("not in image: ") for cell in cells)


def test_a_planted_not_in_image_row_renders_its_reason_and_a_flip_flips_it():
    from automated_security_helper.base import scanner_operational_facets as opsf

    s = scan()
    regs = live_registers()

    def with_image(name, image):
        facet = regs.facets[name].model_copy(update={"image": image})
        return dataclasses.replace(regs, facets={**regs.facets, name: facet})

    bandit = manifest_named(regs, "bandit")
    out = opsf.ImageFacet(route=opsf.ImageRoute.NOT_IN_IMAGE, reason="a planted reason")
    facts = s.read_install_facts(bandit, with_image("bandit", out))
    assert facts.image_reason == "a planted reason"
    matrix = s.scanner_matrix([scanner("a", install=facts)])
    assert rows_by_key(matrix)["a"].cells["image"] == "not in image: a planted reason"

    snyk = manifest_named(regs, "snyk-code")
    assert s.read_install_facts(snyk, regs).image_reason is not None
    back = opsf.ImageFacet(route=opsf.ImageRoute.ASH_WHEEL)
    facts = s.read_install_facts(snyk, with_image("snyk-code", back))
    assert facts.image_reason is None
    matrix = s.scanner_matrix([scanner("a", install=facts)])
    assert rows_by_key(matrix)["a"].cells["image"] == "in image"


def test_the_two_scanners_the_image_leaves_out_say_why():
    rows = rows_by_key(collected()["scanners"])
    for name in ("ferret-scan", "snyk-code"):
        cell = rows[name].cells["image"]
        assert cell.startswith("not in image: ") and len(cell) > 20, name
    assert rows["trivy"].cells["image"] == "in image"


# --- libc -----------------------------------------------------------------------


def test_the_libc_cells_of_every_scanner_are_the_linkage_of_its_linux_assets():
    from automated_security_helper.utils import tool_downloads

    regs = live_registers()
    rows = rows_by_key(collected()["scanners"])
    columns = (("linux/amd64", "libc_x86_64"), ("linux/arm64", "libc_arm64"))
    seen = set()
    for manifest in regs.manifests:
        facet = regs.facets[manifest.name]
        provisionable = tuple(facet.platforms.provisionable)
        for pair, key in columns:
            if not provisionable:
                expected = "not measured"
            elif pair not in provisionable:
                expected = "no asset"
            else:
                platform, _, arch = pair.partition("/")
                tool = facet.runtime.tool_versions_key
                asset = tool_downloads.get_tool_asset(tool, platform, arch)
                expected = asset.linkage.value
            assert rows[manifest.name].cells[key] == expected, (manifest.name, pair)
            seen.add(expected)
    assert {"not measured", "unread", "static"} <= seen


def test_opengrep_reads_static_on_both_linux_architectures():
    cells = rows_by_key(collected()["scanners"])["opengrep"].cells
    assert (cells["libc_x86_64"], cells["libc_arm64"]) == ("static", "static")


@pytest.mark.parametrize("word", ["musl", "glibc", "static", "unread"])
def test_a_planted_linkage_changes_the_cell(monkeypatch, word):
    from automated_security_helper.utils import tool_downloads
    from automated_security_helper.utils.tool_downloads import Linkage

    s = scan()
    real = tool_downloads.get_tool_asset

    def get_tool_asset(tool, target_platform, arch):
        asset = real(tool, target_platform, arch)
        if tool != "gitleaks":
            return asset
        if word == "unread":
            return dataclasses.replace(
                asset,
                linkage=Linkage.UNREAD,
                linkage_source="",
                linkage_read_version="",
            )
        return dataclasses.replace(
            asset,
            linkage=Linkage(word),
            linkage_source="a planted reading",
            linkage_read_version=asset.version,
        )

    monkeypatch.setattr(tool_downloads, "get_tool_asset", get_tool_asset)
    regs = live_registers()
    facts = s.read_install_facts(manifest_named(regs, "gitleaks"), regs)
    assert facts.linkage == {"linux/amd64": word, "linux/arm64": word}
    rows = rows_by_key(fresh_collect()["scanners"])
    cells = rows["gitleaks"].cells
    assert (cells["libc_x86_64"], cells["libc_arm64"]) == (word, word)
    # A tool the plant leaves alone keeps the cell it had.
    before = rows_by_key(collected()["scanners"])["trivy"].cells
    assert rows["trivy"].cells["libc_x86_64"] == before["libc_x86_64"]
    assert rows["trivy"].cells["libc_arm64"] == before["libc_arm64"]


# --- the doctest column ---------------------------------------------------------


def test_the_doctest_cell_of_every_scanner_is_the_alpha_install_plan():
    s = scan()
    module = s.doctest_plan_module()
    regs = live_registers()
    plan = {row.scanner: row for row in module.plan(regs)}
    rows = rows_by_key(collected()["scanners"])
    for manifest in regs.manifests:
        cell = rows[manifest.name].cells["doctest"]
        row = plan.get(manifest.name)
        if row is None:
            assert cell == "not in the install plan", manifest.name
        elif row.status == "install":
            assert cell == "installed in docs-examples", manifest.name
        elif row.status == "exempt":
            assert cell == f"exempt: {' '.join(row.reason.split())}", manifest.name
        elif row.status == "held":
            assert cell == "held for a maintainer decision", manifest.name
        else:
            assert cell == "nothing to install", manifest.name
    assert {row.status for row in plan.values()} >= {"install", "exempt"}


def test_snyk_code_reads_exempt_and_the_installed_alpha_scanners_read_installed():
    rows = rows_by_key(collected()["scanners"])
    assert rows["snyk-code"].cells["doctest"].startswith("exempt: ")
    for name in ("betterleaks", "hadolint", "trivy-repo", "guarddog", "ferret-scan"):
        assert rows[name].cells["doctest"] == "installed in docs-examples", name
    assert rows["bandit"].cells["doctest"] == "not in the install plan"


def test_a_supported_scanner_the_plan_does_not_cover_is_never_called_alpha():
    matrix = scan().scanner_matrix([scanner("a", doctest=doctest_facts("none"))])
    cells = rows_by_key(matrix)["a"].cells
    assert cells["tier"] == "supported"
    assert not [cell for cell in cells.values() if "alpha" in cell.lower()]


def test_no_cell_of_a_scanner_that_is_not_alpha_says_alpha():
    rows = collected()["scanners"].rows
    outside = [row for row in rows if row.cells["tier"] != "alpha"]
    assert outside
    said = {
        (row.key, key): cell
        for row in outside
        for key, cell in row.cells.items()
        if "alpha" in cell.lower()
    }
    assert not said, said


def test_a_planted_exempt_row_changes_the_cell(monkeypatch):
    s = scan()
    monkeypatch.setitem(s.doctest_plan_module().EXEMPT, "snyk-code", "a planted reason")
    rows = rows_by_key(fresh_collect()["scanners"])
    assert rows["snyk-code"].cells["doctest"] == "exempt: a planted reason"
    assert rows["betterleaks"].cells["doctest"] == "installed in docs-examples"


def test_a_planted_held_row_reads_held_and_prints_no_reason(monkeypatch):
    s = scan()
    monkeypatch.setitem(s.doctest_plan_module().HELD, "betterleaks", "a private reason")
    matrices = fresh_collect()
    rows = rows_by_key(matrices["scanners"])
    assert rows["betterleaks"].cells["doctest"] == "held for a maintainer decision"
    for matrix in matrices.values():
        assert not any("a private reason" in text for text in texts_of(matrix))


def test_a_plan_that_cannot_be_made_is_refused_naming_the_plan(monkeypatch):
    m, s = model(), scan()
    module = s.doctest_plan_module()
    monkeypatch.setitem(module.EXEMPT, "bandit", "a planted reason")
    with pytest.raises(m.ModelError, match="alpha doctest install plan"):
        fresh_collect()


# --- target kinds ---------------------------------------------------------------


def test_the_shipped_register_renders_one_row_per_target_kind_and_no_other():
    from automated_security_helper.base import scanner_operational_facets as opsf

    matrix = collected()["target-kinds"]
    keys = [kind.value.replace("_", "-") for kind in opsf.TargetKind]
    assert [row.key for row in matrix.rows] == keys
    assert matrix.members == frozenset(keys)

    regs = live_registers()
    rows = rows_by_key(matrix)
    for kind in opsf.TargetKind:
        key = kind.value.replace("_", "-")
        names = sorted(
            manifest.name
            for manifest in regs.manifests
            if kind in regs.facets[manifest.name].targets.kinds
        )
        cells = rows[key].cells
        if kind in opsf.UNCLAIMED_TARGET_KINDS:
            reason = " ".join(opsf.UNCLAIMED_TARGET_KINDS[kind].split())
            assert names == [], key
            assert (cells["claimed"], cells["scanners"]) == ("no", f"none: {reason}")
        else:
            assert names, key
            listed = ", ".join(f"`{name}`" for name in names)
            assert (cells["claimed"], cells["scanners"]) == ("yes", listed)
    unclaimed = [key for key, row in rows.items() if row.cells["claimed"] == "no"]
    assert sorted(unclaimed) == ["sbom-document", "secrets-git-history"]


def test_a_planted_target_kind_appears_and_an_unclaimed_one_renders_its_reason(
    monkeypatch,
):
    from automated_security_helper.base import scanner_operational_facets as opsf

    members = {kind.name: kind.value for kind in opsf.TargetKind}
    planted = enum.Enum(
        "TargetKind", {**members, "PLANTED_KIND": "planted_kind"}, type=str
    )
    real = {kind.name: reason for kind, reason in opsf.UNCLAIMED_TARGET_KINDS.items()}
    unclaimed = {planted[name]: reason for name, reason in real.items()}
    unclaimed[planted.PLANTED_KIND] = "a planted reason"
    monkeypatch.setattr(opsf, "TargetKind", planted)
    monkeypatch.setattr(opsf, "UNCLAIMED_TARGET_KINDS", unclaimed)
    matrix = fresh_collect()["target-kinds"]
    rows = rows_by_key(matrix)
    assert "planted-kind" in rows
    assert len(rows) == len(members) + 1
    assert rows["planted-kind"].cells["claimed"] == "no"
    assert rows["planted-kind"].cells["scanners"] == "none: a planted reason"


def test_a_planted_target_kind_with_no_reason_and_no_scanner_is_refused(monkeypatch):
    from automated_security_helper.base import scanner_operational_facets as opsf

    members = {kind.name: kind.value for kind in opsf.TargetKind}
    planted = enum.Enum(
        "TargetKind", {**members, "PLANTED_KIND": "planted_kind"}, type=str
    )
    unclaimed = {
        planted[kind.name]: reason
        for kind, reason in opsf.UNCLAIMED_TARGET_KINDS.items()
    }
    monkeypatch.setattr(opsf, "TargetKind", planted)
    monkeypatch.setattr(opsf, "UNCLAIMED_TARGET_KINDS", unclaimed)
    with pytest.raises(model().ModelError, match=r"'planted_kind'.*neither"):
        fresh_collect()


# --- offline behavior -----------------------------------------------------------


def test_the_offline_family_has_a_row_for_every_manifest():
    regs = live_registers()
    matrix = collected()["offline-behavior"]
    assert matrix.members == frozenset(manifest.name for manifest in regs.manifests)
    assert len(matrix.rows) >= 23
    for name in ("mcp-config", "betterleaks", "ferret-scan", "guarddog", "hadolint"):
        assert name in matrix.members, name


def test_every_offline_cell_is_what_the_register_declares():
    from automated_security_helper.base.plugin_provisioning import content_databases

    s = scan()
    regs = live_registers()
    rows = rows_by_key(collected()["offline-behavior"])
    for manifest in regs.manifests:
        name = manifest.name
        network = regs.facets[name].network
        cells = rows[name].cells
        fetches = ", ".join(s.FETCHED_WORDS[kind.value] for kind in network.fetches)
        prefetch = ", ".join(s.PREFETCH_WORDS[kind.value] for kind in network.prefetch)
        databases = ", ".join(
            f"`{entry.name}` ({s.bound_words(int(entry.max_age.total_seconds()))})"
            for entry in content_databases()
            if name in entry.readers
        )
        assert cells["offline"] == s.OFFLINE_WORDS[network.offline_outcome.value], name
        assert cells["network"] == s.FETCH_KIND_WORDS[network.fetch_kind.value], name
        assert cells["fetches"] == (fetches or "none"), name
        assert cells["prefetch"] == (prefetch or "none"), name
        assert cells["sandbox"] == s.SANDBOX_WORDS[network.sandbox_network.value], name
        assert cells["database"] == (databases or "none"), name
        if network.content_database is not None:
            assert network.content_database in cells["database"], name


def test_the_offline_rows_state_what_the_hand_table_stated():
    rows = rows_by_key(collected()["offline-behavior"])
    assert rows["npm-audit"].cells["offline"] == "does not run"
    assert rows["grype"].cells["database"] == "`grype-db` (120 hours)"
    assert rows["trivy"].cells["database"] == "`trivy-db` (24 hours)"
    assert rows["trivy-repo"].cells["database"] == "`trivy-db` (24 hours)"
    assert rows["semgrep"].cells["database"] == "`semgrep-offline-rules` (30 days)"
    assert rows["opengrep"].cells["database"] == "`opengrep-offline-rules` (30 days)"
    assert rows["bandit"].cells["database"] == "none"


def test_a_scanner_the_register_has_no_facets_for_is_refused_naming_it():
    m, s = model(), scan()
    regs = live_registers()
    bare = dataclasses.replace(
        regs, facets={k: v for k, v in regs.facets.items() if k != "bandit"}
    )
    manifest = manifest_named(regs, "bandit")
    with pytest.raises(m.ModelError, match=r"'bandit'.*facets"):
        s.read_offline_facts(manifest, bare)
    with pytest.raises(m.ModelError, match=r"'bandit'.*facets"):
        s.read_install_facts(manifest, bare)


def test_a_content_database_the_facet_names_and_the_register_lacks_is_refused(
    monkeypatch,
):
    import automated_security_helper.base.plugin_provisioning as provisioning

    m, s = model(), scan()
    regs = live_registers()
    monkeypatch.setattr(provisioning, "content_databases", lambda: ())
    with pytest.raises(m.ModelError, match=r"'grype'.*grype-db"):
        s.read_offline_facts(manifest_named(regs, "grype"), regs)


# --- a manifest added to the registry -------------------------------------------


def test_a_manifest_added_to_the_registry_appears_in_the_scanner_and_offline_families(
    monkeypatch,
):
    import automated_security_helper.plugin_manifests as manifests

    real = manifests.scanner_manifests()
    bandit = next(m for m in real if m.name == "bandit")
    extra = bandit.model_copy(update={"name": "planted-scanner"})
    monkeypatch.setattr(manifests, "scanner_manifests", lambda: (*real, extra))
    matrices = fresh_collect()
    for name in ("scanners", "offline-behavior"):
        assert "planted-scanner" in matrices[name].members, name
        assert len(matrices[name].rows) == len(real) + 1, name
    rows = rows_by_key(matrices["scanners"])
    for key in ("install", "managed", "image", "programs", "prerequisites"):
        assert rows["planted-scanner"].cells[key] == rows["bandit"].cells[key], key
    assert rows["planted-scanner"].cells["doctest"] == "not in the install plan"
