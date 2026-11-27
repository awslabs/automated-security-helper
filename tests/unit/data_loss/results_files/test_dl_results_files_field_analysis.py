"""``ash inspect sarif-fields``: one report that cannot be read must not hide the others.

Only files under reports/ are used, so no scanner's own output is read here.
Each case is a pin of a loud refusal: the command says which file it could not
read, counts it, exits non-zero, and still analyzes the files it could read.
"""

import json
import sys

import pytest
from typer.testing import CliRunner

from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
)
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    valid_results_document,
)

pytestmark = pytest.mark.unit

NAMES = ["ash.sarif", "first.sarif", "second.sarif"]


def _report_text() -> str:
    return json_text(valid_results_document()["sarif"])


def _reports(tmp_path, damaged=None):
    reports = tmp_path / "out" / "reports"
    reports.mkdir(parents=True)
    for name in NAMES:
        content = damaged if (name == "first.sarif" and damaged is not None) else None
        target = reports / name
        if content is None:
            target.write_text(_report_text(), encoding="utf-8")
        elif isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return reports


def _run(tmp_path):
    from automated_security_helper.cli.main import app

    return CliRunner().invoke(
        app,
        [
            "inspect",
            "sarif-fields",
            "--sarif-dir",
            str(tmp_path / "out"),
            "--output-dir",
            str(tmp_path / "inspect"),
        ],
    )


def _unwrapped(text: str) -> str:
    """Console text with every whitespace removed: the console folds a long line
    at its width, so a needle is compared in the same form."""
    return "".join(text.split())


def _analyzed(tmp_path) -> set:
    """The reports (named by their stem) that contributed a field to the output."""
    fields = json.loads(
        (tmp_path / "inspect" / "sarif_fields.json").read_text(encoding="utf-8")
    )
    return {name for scanners in fields.values() for name in scanners}


def test_the_valid_reports_are_all_analyzed(tmp_path):
    _reports(tmp_path)

    result = _run(tmp_path)

    assert result.exit_code == 0, result.output
    assert _unwrapped("could not be read") not in _unwrapped(result.output)
    assert _analyzed(tmp_path) == {"ash", "first", "second"}


DAMAGED_ROWS = {
    "wrong-type": json.dumps({"runs": {"tool": {}}}),
    "cut": cut_inside(_report_text(), '"middle finding"'),
    "not-utf8": _report_text()
    .encode("utf-8")
    .replace(b"middle finding", b"middle " + UNDECODABLE_UTF8),
}


@pytest.mark.parametrize("damaged", list(DAMAGED_ROWS.values()), ids=list(DAMAGED_ROWS))
def test_a_report_that_cannot_be_read_is_named_counted_and_fails_the_run(
    tmp_path, damaged
):
    _reports(tmp_path, damaged)

    result = _run(tmp_path)

    assert result.exit_code == 1, result.output
    printed = _unwrapped(result.output)
    assert _unwrapped("Error processing") in printed
    assert _unwrapped("first.sarif") in printed
    assert _unwrapped("1 of 3 SARIF file(s) could not be read") in printed
    # The two reports that can be read are still analyzed, and the one that
    # cannot is named and counted but contributes no field.
    assert _analyzed(tmp_path) == {"ash", "second"}


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege")
def test_a_report_that_is_a_link_is_not_followed_and_fails_the_run(tmp_path):
    reports = _reports(tmp_path)
    target = tmp_path / "elsewhere.sarif"
    target.write_text(_report_text(), encoding="utf-8")
    (reports / "first.sarif").unlink()
    (reports / "first.sarif").symlink_to(target)

    result = _run(tmp_path)

    assert result.exit_code == 1, result.output
    assert _unwrapped("first.sarif") in _unwrapped(result.output)
    assert _analyzed(tmp_path) == {"ash", "second"}
