"""`ash config lint --fix` rewrites the whole file: what it must keep or say."""

from pathlib import Path

import pytest

from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    LINT_FIXTURE,
    rule_fields,
    run_config,
    suppressions_of,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
)

pytestmark = pytest.mark.unit

SCHEMA_LINE = "# yaml-language-server: $schema=https://example.invalid/AshConfig.json"


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return tmp_path / ".ash.yaml"


def _lint_fix(cfg: Path):
    return run_config(["lint", "--config", str(cfg), "--fix", "--non-interactive"])


def test_the_fix_reports_the_comments_its_rewrite_removes(cfg, capture):
    write_text(
        cfg,
        LINT_FIXTURE.replace("# Reviewed entries.", f"# Reviewed entries {CANARY}."),
    )
    result = _lint_fix(cfg)
    assert "Fixed 1 issue" in result.output, result.output
    assert_ash_warning_naming(
        capture, ".ash.yaml", "7 comment lines", "lines 1, 4, 6, 17, 18 and 2 more"
    )
    assert_not_echoed(ash_messages(capture))


def test_every_suppression_survives_the_fix_and_the_missing_line_end_is_added(cfg):
    write_text(cfg, LINT_FIXTURE)
    _lint_fix(cfg)
    entries = suppressions_of(cfg)
    assert rule_fields(entries) == [
        ("B102", "src/two.py", "reviewed two"),
        ("B101", "src/one.py", "reviewed one"),
        ("B103", "src/three.py", "reviewed three"),
    ]
    by_rule = {e["rule_id"]: e for e in entries}
    assert by_rule["B101"]["line_start"] == 10
    assert by_rule["B101"]["line_end"] == 10


def test_a_schema_only_comment_is_kept_and_not_reported(cfg, capture):
    text = SCHEMA_LINE + "\n" + LINT_FIXTURE.split("\n", 1)[1]
    for comment in (
        "  # agreed in review",
        "    # Reviewed entries.\n",
        "    # Retired 2026-01-01, kept for the audit trail:\n",
        "    # - rule_id: B104\n",
        "    #   path: src/four.py\n",
        "    #   reason: reviewed four\n",
    ):
        text = text.replace(comment, "", 1)
    # The edits took: the schema line is the only comment left in the input.
    assert text.count("#") == 1, text
    write_text(cfg, text)
    result = _lint_fix(cfg)
    assert "Fixed 1 issue" in result.output, result.output
    # The file's own schema line is still its first line, and nothing was said.
    assert cfg.read_text(encoding="utf-8").startswith(SCHEMA_LINE + "\n")
    assert_no_ash_warning(capture)


def test_a_fix_that_applies_nothing_writes_nothing_and_reports_nothing(cfg, capture):
    text = "# a comment\nproject_name: demo\n"
    write_text(cfg, text)
    before = cfg.read_bytes()
    _lint_fix(cfg)
    assert_bytes_unchanged(cfg, before)
    assert_no_ash_warning(capture)


def _assert_refused(result, cfg: Path, before: bytes, *words: str) -> None:
    """A refusal, not a crash: SystemExit with a non-zero code, the words in the
    output, the file as it was."""
    assert isinstance(result.exception, SystemExit), (
        f"{type(result.exception).__name__}: {result.output}"
    )
    assert result.exit_code != 0, result.output
    for word in words:
        assert word in result.output, result.output
    assert_bytes_unchanged(cfg, before)


def test_an_environment_reference_in_the_file_is_refused_and_untouched(
    cfg, monkeypatch
):
    monkeypatch.setenv("ASH_DEMO_TOKEN", CANARY)
    write_text(
        cfg,
        LINT_FIXTURE.replace("project_name: demo", "project_name: ${ASH_DEMO_TOKEN}"),
    )
    before = cfg.read_bytes()
    result = _lint_fix(cfg)
    # The refusal's own words. "environment" alone is part of this test's
    # temporary directory name, which the header line prints before any refusal,
    # so a refusal for another reason would have met it.
    _assert_refused(
        result,
        cfg,
        before,
        "would replace each of the environment references",
        "make these fixes by hand",
    )
    assert_not_echoed([result.output])


def test_a_toml_config_with_a_fixable_issue_is_refused_and_untouched(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ".ash.toml"
    write_text(
        path,
        '# note\nproject_name = "demo"\n[[global_settings.suppressions]]\n'
        'rule_id = "B101"\npath = "src/one.py"\nline_start = 10\nreason = "r"\n',
    )
    before = path.read_bytes()
    result = run_config(["lint", "--config", str(path), "--fix", "--non-interactive"])
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code != 0, result.output
    assert "rewrites YAML and JSON config files" in result.output, result.output
    assert_bytes_unchanged(path, before)


@pytest.mark.parametrize(
    ("old", "new", "needle", "value", "lines"),
    [
        pytest.param(
            "project_name: demo\n",
            "project_name: demo\nfail_on_incomplete_scanners: sometimes\n",
            "fail_on_incomplete_scanners",
            "sometimes",
            # The inserted line moves every comment below it down by one.
            "lines 1, 5, 7, 18, 19 and 2 more",
            id="wrong-type",
        ),
        pytest.param(
            "severity_threshold: MEDIUM",
            "severity_threshold: SEVERE",
            "severity_threshold",
            "SEVERE",
            "lines 1, 4, 6, 17, 18 and 2 more",
            id="bad-enum",
        ),
    ],
)
def test_the_fix_rewrites_a_value_the_model_refuses_says_so_and_lint_still_refuses_it(
    cfg, capture, old, new, needle, value, lines
):
    """The fix writes the parsed settings, so a value the model refuses is kept as
    written, and it says so: the Fixed line and the warning that names the comment
    lines the rewrite removed. Lint's check of the written file still refuses the
    value: the listing it prints after the fix names the field, and the command
    prints its own refusal sentence and exits 3."""
    write_text(cfg, LINT_FIXTURE.replace(old, new, 1))
    result = _lint_fix(cfg)
    assert isinstance(result.exception, SystemExit), result.output
    assert result.exit_code == 3, result.output
    assert needle in result.output, result.output
    # The listing of the written file's issues, which the command prints when they
    # differ from the first lint's (the fix removed one). The needle above is met by
    # the first lint's listing already, so it is read here after this header.
    _, header, remaining = result.output.partition("Remaining after the fixes:")
    assert header, result.output
    assert needle in remaining, result.output
    # The command's own sentence, which the issue lines above it do not hold.
    assert "A scan refuses this configuration (exit 3)" in result.output, result.output
    # The file was written, and the rewrite said what it removed.
    assert "Fixed 1 issue" in result.output, result.output
    assert_ash_warning_naming(capture, ".ash.yaml", "7 comment lines", lines)
    assert value in cfg.read_text(encoding="utf-8"), result.output
    entries = suppressions_of(cfg)
    assert rule_fields(entries) == [
        ("B102", "src/two.py", "reviewed two"),
        ("B101", "src/one.py", "reviewed one"),
        ("B103", "src/three.py", "reviewed three"),
    ]
    assert {e["rule_id"]: e for e in entries}["B101"]["line_end"] == 10


def test_an_oversized_file_is_refused_and_untouched(cfg):
    from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES

    write_text(
        cfg, "project_name: demo\n# " + "x" * (ASH_CONFIG_MAX_FILE_BYTES + 1) + "\n"
    )
    before = cfg.read_bytes()
    result = _lint_fix(cfg)
    _assert_refused(result, cfg, before, "is larger than")
    assert result.exit_code == 3, result.output


def test_a_file_that_does_not_decode_is_refused_and_untouched(cfg):
    cfg.write_bytes(
        b"project_name: demo\nglobal_settings:\n  suppressions:\n    - rule_id: "
        + bytes([0xFF, 0xFE, 0xFA])
        + b"\n"
    )
    before = cfg.read_bytes()
    result = _lint_fix(cfg)
    _assert_refused(result, cfg, before, "not UTF-8")
    assert result.exit_code == 3, result.output


def test_a_truncated_file_is_refused_and_untouched(cfg):
    write_text(cfg, "project_name: demo\nglobal_settings:\n  suppressions: [\n")
    before = cfg.read_bytes()
    result = _lint_fix(cfg)
    _assert_refused(result, cfg, before, "could not be parsed")
    assert result.exit_code == 3, result.output


def test_a_declined_fix_writes_nothing(cfg, capture):
    write_text(cfg, LINT_FIXTURE)
    before = cfg.read_bytes()
    result = run_config(["lint", "--config", str(cfg), "--fix"], stdin="n\n")
    assert_bytes_unchanged(cfg, before)
    assert "Aborted" in result.output
    assert_no_ash_warning(capture)
