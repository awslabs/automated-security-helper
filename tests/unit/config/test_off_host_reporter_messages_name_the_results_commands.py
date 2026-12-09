# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The off-host reporter warnings name the commands as they are spelled now.

``ash results report`` and ``ash results merge`` read a config file that may be the
scanned repository's own, so a reporter that sends findings off the host takes
whether it runs, and where it sends, from ``--config-overrides`` alone. The warning
that names the settings each command ignored says why and what to type instead, and
it named the commands ``ash report`` and ``ash merge``, their retired spellings, in
the very sentence that tells the operator what to run.

Each clause of the two commands' config sources is read for its command's spelling
and for the retired one. The matcher has its own cases, a retired spelling it must
find and a current one it must not.
"""

import re

import pytest

from automated_security_helper.config.untrusted_source import (
    MERGE_CONFIG_FILE,
    REPORT_CONFIG_FILE,
)

pytestmark = pytest.mark.unit

#: ``ash report`` or ``ash merge`` as a whole command: ``ash results report`` does
#: not hold it, nor does a longer word such as ``ash reporter``.
RETIRED = re.compile(r"(?<![\w-])ash (report|merge)(?![\w-])")


@pytest.mark.parametrize(
    ("source", "command"),
    [
        pytest.param(REPORT_CONFIG_FILE, "ash results report", id="report-config-file"),
        pytest.param(MERGE_CONFIG_FILE, "ash results merge", id="merge-config-file"),
    ],
)
@pytest.mark.parametrize("clause", ["reason", "remedy", "modules_remedy"])
def test_each_clause_names_its_command_as_it_is_spelled_now(clause, source, command):
    text = " ".join(getattr(source, clause).split())

    assert command in text, text
    assert RETIRED.search(text) is None, text


@pytest.mark.parametrize(
    ("text", "retired"),
    [
        pytest.param("ash report cannot tell", True, id="report"),
        pytest.param("with ash merge's --config-overrides", True, id="merge"),
        pytest.param("ash results report cannot tell", False, id="results-report"),
        pytest.param(
            "with ash results merge's --config-overrides", False, id="results-merge"
        ),
        pytest.param("the ash reporter", False, id="a-longer-word"),
    ],
)
def test_the_retired_spelling_is_found_only_as_a_whole_command(text, retired):
    assert (RETIRED.search(text) is not None) is retired
