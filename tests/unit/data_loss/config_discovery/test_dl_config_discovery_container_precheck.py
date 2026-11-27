"""Container mode parse-checks the config before it starts a runner: a file that
does not parse is refused with exit 3, naming the file, and no runner starts."""

from unittest.mock import MagicMock, patch

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    write_bytes,
    write_text,
)

pytestmark = pytest.mark.unit

DOC = {
    "project_name": "dl-demo",
    "fail_on_findings": False,
    "global_settings": {"severity_threshold": "LOW"},
}

TOML = (
    'project_name = "dl-demo"\nfail_on_findings = false\n'
    '[global_settings]\nseverity_threshold = "LOW"\n'
)


def _opts(tmp_path, config):
    from automated_security_helper.core.enums import RunMode
    from automated_security_helper.interactions.run_ash_scan import ScanOptions

    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    out = tmp_path / "out"
    out.mkdir(parents=True, exist_ok=True)
    return ScanOptions(
        source_dir=src, output_dir=out, mode=RunMode.container, config=str(config)
    )


def _refused(opts, capsys, name):
    from automated_security_helper.interactions.run_ash_scan import (
        ScanRefusedExit,
        _run_container_mode,
    )

    runner = MagicMock()
    with patch(
        "automated_security_helper.interactions.run_ash_scan.run_ash_container",
        runner,
    ):
        with pytest.raises(ScanRefusedExit) as refused:
            _run_container_mode(opts, MagicMock())

    assert refused.value.code == 3
    assert runner.call_count == 0, "the runner was started for a refused config"
    output = capsys.readouterr().out
    assert name in output, output
    return output


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)


def test_empty_field_an_empty_json_file_is_refused(tmp_path, capsys):
    cfg = write_text(tmp_path / "empty.json", "")

    output = _refused(_opts(tmp_path, cfg), capsys, "empty.json")

    assert "could not be parsed" in output


def test_undecodable_bytes_in_a_json_value_are_refused(tmp_path, capsys):
    cfg = write_bytes(
        tmp_path / "bad.json", b'{"project_name": "dl' + UNDECODABLE_UTF8 + b'"}'
    )

    output = _refused(_opts(tmp_path, cfg), capsys, "bad.json")

    assert "not UTF-8 at byte offset" in output


@pytest.mark.parametrize(
    ("name", "text", "needle"),
    [
        ("cut.json", json_text(DOC), '"dl-demo"'),
        ("cut.yaml", "project_name: [dl-demo, x]\n", "dl-demo"),
        ("cut.toml", TOML, '"dl-demo"'),
    ],
    ids=["json", "yaml", "toml"],
)
def test_truncated_a_document_cut_inside_a_value_is_refused(
    tmp_path, capsys, name, text, needle
):
    cfg = write_text(tmp_path / name, cut_inside(text, needle))

    output = _refused(_opts(tmp_path, cfg), capsys, name)

    assert "could not be parsed" in output
