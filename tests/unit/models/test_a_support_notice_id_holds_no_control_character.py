"""The id of a support notice, and of an upgrade path, holds no control character.

Why this exists
---------------
A notice combined from several runs is said in a warning that names its id, and a path
the runs were not all offered is named by its id too (``paths.<id>``). Those ids come
from a results file, a shard's or a project's, so a file could carry an id with a
newline or an escape in it, and the warning would write the line the id chose: on a CI
runner that is a workflow command, on a terminal it can overwrite the line before it.
The model took any text for an id.

An id is a token the support register spells in plain characters, so the model refuses
the characters a terminal or a log viewer acts on instead of showing (the set
``utils.terminal_text.is_shown_as_escape`` names: controls, format characters such as a
bidirectional override or a zero-width space, line and paragraph separators). The
refusal names the field and quotes nothing it was given. A results file read with the
context of ``warning_of_dropped_keys`` drops such a notice and counts it, as it drops
any notice it cannot read, so the combining step never meets the id.

The controls are the ordinary ids the register uses and a few with characters a control
guard could get wrong: a space and a letter outside ASCII.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.unit.models._support_notice_helpers import (
    cpu_notice,
    results_file_with_notices,
    sandbox_notice,
    upgrade_path,
)

pytestmark = pytest.mark.unit

#: The code points are named in words, not written out: a literal one would be a
#: control character in this file.
ESCAPE = chr(0x1B)
NULL = chr(0)
LINE_SEPARATOR = chr(0x2028)
RIGHT_TO_LEFT_OVERRIDE = chr(0x202E)
ZERO_WIDTH_SPACE = chr(0x200B)
E_ACUTE = chr(0xE9)

#: What a forged log line looks like: an id whose second line is a CI runner command.
FORGED = "host.cpu.row\n::error title=ASH::forged-line"

CONTROL_IDS = {
    "a newline": "host.cpu\nmarker",
    "a carriage return": "host.cpu\rmarker",
    "a tab": "host.cpu\tmarker",
    "an escape": f"host.cpu{ESCAPE}[31mmarker",
    "a null": f"host.cpu{NULL}marker",
    "a line separator": f"host.cpu{LINE_SEPARATOR}marker",
    "a right-to-left override": f"host.cpu{RIGHT_TO_LEFT_OVERRIDE}marker",
    "a zero-width space": f"host.cpu{ZERO_WIDTH_SPACE}marker",
    "a forged line": FORGED,
}


@pytest.mark.parametrize("value", CONTROL_IDS.values(), ids=list(CONTROL_IDS))
def test_a_notice_id_with_a_control_character_is_refused(value):
    with pytest.raises(ValidationError) as refused:
        cpu_notice(id=value)

    message = str(refused.value)
    # The refusal names the field and the reason, and quotes nothing it was given.
    assert "control character" in message, message
    assert "marker" not in message
    assert "forged-line" not in message


@pytest.mark.parametrize("value", CONTROL_IDS.values(), ids=list(CONTROL_IDS))
def test_an_upgrade_path_id_with_a_control_character_is_refused(value):
    with pytest.raises(ValidationError) as refused:
        upgrade_path(value, "same-os", "One sentence.")

    message = str(refused.value)
    assert "control character" in message, message
    assert "marker" not in message
    assert "forged-line" not in message


@pytest.mark.parametrize(
    "value",
    [
        "host.cpu.below-polars-runtime",
        "scanner.guarddog.sandbox-replaced",
        "a row with spaces",
        f"caf{E_ACUTE}",
        "x86-host-with-features",
    ],
)
def test_control_an_id_without_a_control_character_is_accepted(value):
    assert cpu_notice(id=value).id == value
    assert upgrade_path(value, "same-os", "One sentence.").id == value


def test_a_results_file_notice_with_such_an_id_is_dropped(tmp_path, capture):
    forged = {**cpu_notice().model_dump(mode="json"), "id": FORGED}
    path = results_file_with_notices(
        tmp_path, forged, sandbox_notice().model_dump(mode="json")
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    # RED at the base: the notice was kept, id and all.
    assert loaded.metadata.support_notices == [sandbox_notice()]
    said = [
        record.getMessage()
        for record in capture.records
        if "Dropped" in record.getMessage()
    ]
    assert len(said) == 1, said
    assert "Dropped 1 support notice" in said[0], said[0]
    assert "forged-line" not in said[0], said[0]


def test_a_results_file_notice_whose_path_has_such_an_id_is_dropped(tmp_path):
    record = cpu_notice().model_dump(mode="json")
    record["paths"][0]["id"] = FORGED
    path = results_file_with_notices(
        tmp_path, record, sandbox_notice().model_dump(mode="json")
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [sandbox_notice()]
