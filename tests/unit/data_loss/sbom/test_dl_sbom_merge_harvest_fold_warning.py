"""A harvested copy folded onto a listed package is named when the merge leaves it out.

A second SBOM can hold a harvest-stamped component whose purl the merged SBOM
already lists under another bom-ref. The merge lists the package once and keeps the
listed component whole, so the sdist sha256, the URL and the locations the copy
carried are not in the merged SBOM. Each case builds two valid SBOMs, lets the merge
fold a copy, and asserts that every other component survives, that the merged SBOM
is the one the merge has always written, and that the copy is named at WARNING with
what it carried.
"""

from __future__ import annotations

from typing import Any

import pytest

from automated_security_helper.utils.sbom_merge import merge_cyclonedx_reports
from automated_security_helper.utils.sdist_harvest import (
    PROPERTY_PARENT_PURL,
    PROPERTY_SDIST_SHA256,
    PROPERTY_SOURCE_URL,
)
from tests.unit.data_loss.dl_kit.dl_mutations import with_item
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_siblings_survive,
)
from tests.unit.data_loss.sbom.dl_sbom import (
    HELD,
    INCOMING,
    component_dumps,
    component_key,
    report,
)

pytestmark = pytest.mark.unit

#: The crate the copies are of. Each copy has its own bom-ref: syft ends a cargo
#: bom-ref with a package-id that differs from one run to the next.
PURL = "pkg:cargo/x@1"
FIRST_REF = f"{PURL}?package-id=aaaa"
SECOND_REF = f"{PURL}?package-id=bbbb"
THIRD_REF = f"{PURL}?package-id=cccc"

#: What each copy carries: the sha256 and URL of the sdist it was read from, and the
#: file syft found it in, under the harvest directory of that sdist's package.
FIRST_SHA = "a" * 64
FIRST_URL = "https://files.example.invalid/first-1.0.tar.gz"
FIRST_LOCATION = "sdist-locks/first/1.0/Cargo.lock"
SECOND_SHA = "b" * 64
SECOND_URL = "https://files.example.invalid/second-2.0.tar.gz"
SECOND_LOCATION = "sdist-locks/second/2.0/Cargo.lock"
THIRD_SHA = "c" * 64
THIRD_URL = "https://files.example.invalid/third-3.0.tar.gz"
THIRD_LOCATION = "sdist-locks/third/3.0/Cargo.lock"

#: Where a pass over a built artifact finds the same crate: no harvest directory, so
#: no stamps.
HELD_LOCATION = "bin/tool"

#: The most locations one warning names.
LOCATIONS_NAMED = 20

#: A newline, a carriage return and ESC, and the text the log writes for the first
#: and the last: a backslash, an x and two hex digits.
NEWLINE = chr(10)
RETURN = chr(13)
ESCAPE = chr(0x1B)
BACKSLASH = chr(92)
NEWLINE_SHOWN = BACKSLASH + "x0a"
ESCAPE_SHOWN = BACKSLASH + "x1b"


def _crate(
    ref: str,
    properties: list[dict[str, Any]],
    *,
    name: str = "x",
    version: str = "1",
) -> dict[str, Any]:
    """A cargo library component as syft writes it, with *properties*."""
    return {
        "type": "library",
        "bom-ref": ref,
        "name": name,
        "version": version,
        "purl": f"pkg:cargo/{name}@{version}",
        "properties": properties,
    }


def _harvested(
    ref: str,
    sha256: str,
    url: str,
    locations: list[str],
    *,
    name: str = "x",
    version: str = "1",
) -> dict[str, Any]:
    """A component the harvest stamped: where syft found it, then the three stamps."""
    located = [
        {"name": f"syft:location:{n}:path", "value": path}
        for n, path in enumerate(locations)
    ]
    properties: list[dict[str, Any]] = [
        {"name": "syft:package:language", "value": "rust"},
        *located,
        {"name": PROPERTY_SDIST_SHA256, "value": sha256},
        {"name": PROPERTY_PARENT_PURL, "value": "pkg:pypi/parent@1.0"},
        {"name": PROPERTY_SOURCE_URL, "value": url},
    ]
    return _crate(ref, properties, name=name, version=version)


def _incoming(*copies: dict[str, Any]) -> dict[str, Any]:
    """The second SBOM with *copies* in the middle of its three components."""
    document = INCOMING
    for position, copy in enumerate(copies, start=1):
        document = with_item(document, "/components", position, copy)
    return document


def _merge(held: dict[str, Any], incoming: dict[str, Any]) -> Any:
    merged = merge_cyclonedx_reports(report(held), report(incoming))
    assert merged is not None
    return merged


def _dumps(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The components of *document*, each the way the SBOM writes it."""
    return component_dumps(report(document))


def _assert_survive(merged: Any, expected: list[dict[str, Any]]) -> None:
    """The merge lists *expected*, in order, each whole, and nothing else."""
    assert_siblings_survive(
        expected, component_dumps(merged), bad_index=None, key=component_key
    )


def _assert_holds(message: str, *needles: str) -> None:
    """*message* holds every needle; a failure shows what it said."""
    missing = [needle for needle in needles if needle not in message]
    assert not missing, f"the warning does not hold {missing!r}; it reads: {message}"


def test_a_second_harvested_copy_of_one_purl_is_named_when_folded(capture):
    """The second SBOM holds two harvested copies of one crate. The merge lists the
    package once, as the first copy, and says what the second one carried."""
    first = _harvested(FIRST_REF, FIRST_SHA, FIRST_URL, [FIRST_LOCATION])
    second = _harvested(SECOND_REF, SECOND_SHA, SECOND_URL, [SECOND_LOCATION])

    merged = _merge(HELD, _incoming(first, second))

    # The package is listed once, as the first copy and whole, and every other
    # component of both SBOMs is there.
    _assert_survive(merged, _dumps(HELD) + _dumps(_incoming(first)))
    record = assert_ash_warning_naming(
        capture, PURL, SECOND_SHA, SECOND_URL, SECOND_LOCATION
    )
    assert ash_warnings(capture) == [record]
    message = record.getMessage()
    # The warning holds every field in full: the whole sha256 and URL, both
    # bom-refs and the location, each as a needle of its own.
    _assert_holds(
        message,
        PURL,
        SECOND_SHA,
        SECOND_URL,
        SECOND_REF,
        FIRST_REF,
        SECOND_LOCATION,
    )
    # It says what happened in words.
    _assert_holds(
        message,
        "not listed on its own",
        "dependency entries",
        "not in the merged SBOM",
    )
    # It names what the second copy carried, not what the listed one did.
    for kept in (FIRST_SHA, FIRST_URL, FIRST_LOCATION):
        assert kept not in message


def test_a_harvested_copy_of_a_held_package_is_named_when_folded(capture):
    """The first SBOM lists the crate under another bom-ref, with no stamps. The merge
    keeps that component whole and says what the harvested copy carried."""
    held_crate = _crate(
        FIRST_REF,
        [
            {"name": "syft:package:language", "value": "rust"},
            {"name": "syft:location:0:path", "value": HELD_LOCATION},
        ],
    )
    held = with_item(HELD, "/components", 1, held_crate)
    stamped = _harvested(SECOND_REF, SECOND_SHA, SECOND_URL, [SECOND_LOCATION])

    merged = _merge(held, _incoming(stamped))

    _assert_survive(merged, _dumps(held) + _dumps(INCOMING))
    record = assert_ash_warning_naming(
        capture, PURL, SECOND_SHA, SECOND_URL, SECOND_LOCATION
    )
    assert ash_warnings(capture) == [record]
    message = record.getMessage()
    _assert_holds(message, SECOND_REF, FIRST_REF)
    assert HELD_LOCATION not in message


def test_a_harvested_package_nothing_lists_is_added_and_nothing_is_warned(capture):
    """A control: a stamped crate that no one lists is added as it is, so a warning in
    the other cases is the fold's and not every stamped component's."""
    other = _harvested(
        "pkg:cargo/z@3?package-id=dddd",
        THIRD_SHA,
        THIRD_URL,
        [THIRD_LOCATION],
        name="z",
        version="3",
    )
    incoming = _incoming(other)

    merged = _merge(HELD, incoming)

    _assert_survive(merged, _dumps(HELD) + _dumps(incoming))
    assert_no_ash_warning(capture)


def test_a_location_with_a_newline_and_an_escape_is_shown_on_one_line(capture):
    """A location is text an archive chose. The warning shows a newline and an ESC
    in it as escapes, so the warning stays one line, and the merge is unchanged."""
    located = f"sdist-locks/second/2.0/Cargo{NEWLINE}forged{ESCAPE}[2K.lock"
    shown = f"sdist-locks/second/2.0/Cargo{NEWLINE_SHOWN}forged{ESCAPE_SHOWN}[2K.lock"
    first = _harvested(FIRST_REF, FIRST_SHA, FIRST_URL, [FIRST_LOCATION])
    second = _harvested(SECOND_REF, SECOND_SHA, SECOND_URL, [located])

    merged = _merge(HELD, _incoming(first, second))

    _assert_survive(merged, _dumps(HELD) + _dumps(_incoming(first)))
    record = assert_ash_warning_naming(capture, PURL, SECOND_SHA, SECOND_URL)
    message = record.getMessage()
    for control in (NEWLINE, RETURN, ESCAPE):
        assert control not in message, f"the warning holds {control!r}: {message!r}"
    _assert_holds(message, NEWLINE_SHOWN, ESCAPE_SHOWN, shown)


@pytest.mark.parametrize(
    ("count", "more"),
    [
        pytest.param(20, 0, id="twenty"),
        pytest.param(21, 1, id="twenty-one"),
        pytest.param(25, 5, id="twenty-five"),
    ],
)
def test_the_first_twenty_locations_of_a_folded_copy_are_named(capture, count, more):
    """A copy can carry any number of locations. The warning names the first twenty,
    in order, and counts the rest."""
    paths = [f"sdist-locks/second/2.0/Cargo-{n:02d}.lock" for n in range(count)]
    first = _harvested(FIRST_REF, FIRST_SHA, FIRST_URL, [FIRST_LOCATION])
    second = _harvested(SECOND_REF, SECOND_SHA, SECOND_URL, paths)

    merged = _merge(HELD, _incoming(first, second))

    _assert_survive(merged, _dumps(HELD) + _dumps(_incoming(first)))
    record = assert_ash_warning_naming(capture, PURL, SECOND_SHA)
    message = record.getMessage()
    named = paths[:LOCATIONS_NAMED]
    _assert_holds(message, *named)
    positions = [message.index(path) for path in named]
    assert positions == sorted(positions)
    for left_out in paths[LOCATIONS_NAMED:]:
        assert left_out not in message
    if more:
        _assert_holds(message, f", and {more} more")
    else:
        assert " more" not in message


@pytest.mark.parametrize(
    ("properties", "named", "said", "not_said"),
    [
        pytest.param(
            [{"name": PROPERTY_SDIST_SHA256, "value": SECOND_SHA}],
            [SECOND_SHA],
            ["no source URL recorded", "no location recorded"],
            ["no sdist sha256 recorded"],
            id="only-the-sha256",
        ),
        pytest.param(
            [
                {"name": "syft:location:0:path", "value": SECOND_LOCATION},
                {"name": PROPERTY_SDIST_SHA256},
                {"name": PROPERTY_SOURCE_URL, "value": SECOND_URL},
            ],
            [SECOND_LOCATION, SECOND_URL],
            ["no sdist sha256 recorded"],
            ["no source URL recorded", "no location recorded"],
            id="a-sha256-with-no-value",
        ),
    ],
)
def test_a_value_the_folded_copy_lacks_is_said_to_be_missing(
    capture, properties, named, said, not_said
):
    """The warning does not leave out what the copy lacks: it says so."""
    first = _harvested(FIRST_REF, FIRST_SHA, FIRST_URL, [FIRST_LOCATION])
    second = _crate(SECOND_REF, properties)

    merged = _merge(HELD, _incoming(first, second))

    _assert_survive(merged, _dumps(HELD) + _dumps(_incoming(first)))
    record = assert_ash_warning_naming(capture, PURL, SECOND_REF)
    message = record.getMessage()
    _assert_holds(message, *named, *said)
    for absent in not_said:
        assert absent not in message


def test_each_folded_copy_gets_a_warning_of_its_own(capture):
    """Three copies of one crate: the first is listed, and each of the other two is
    named in its own warning with its own stamps."""
    first = _harvested(FIRST_REF, FIRST_SHA, FIRST_URL, [FIRST_LOCATION])
    second = _harvested(SECOND_REF, SECOND_SHA, SECOND_URL, [SECOND_LOCATION])
    third = _harvested(THIRD_REF, THIRD_SHA, THIRD_URL, [THIRD_LOCATION])

    merged = _merge(HELD, _incoming(first, second, third))

    _assert_survive(merged, _dumps(HELD) + _dumps(_incoming(first)))
    named_second = assert_ash_warning_naming(
        capture, PURL, SECOND_REF, SECOND_SHA, SECOND_URL, SECOND_LOCATION
    )
    named_third = assert_ash_warning_naming(
        capture, PURL, THIRD_REF, THIRD_SHA, THIRD_URL, THIRD_LOCATION
    )
    assert ash_warnings(capture) == [named_second, named_third]
    assert THIRD_SHA not in named_second.getMessage()
    assert SECOND_SHA not in named_third.getMessage()
