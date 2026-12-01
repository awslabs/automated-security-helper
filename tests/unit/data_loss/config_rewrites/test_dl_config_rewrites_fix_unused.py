"""`ash config lint --fix-unused` comments out suppressions by a text edit.

The edit keeps every line it does not comment out. The report it reads is
machine input: one document, refused whole when it cannot be read as one, an
entry that is not a suppression named and skipped.
"""

import json
from pathlib import Path

import pytest
import yaml

from automated_security_helper.config.config_linter import (
    ConfigLinter,
    LintCategory,
    LintSeverity,
    UnusedSuppressionsNotEditable,
)
from tests.unit.data_loss.config_rewrites.dl_config_rewrites import (
    COMMENTED_CONFIG,
    rule_fields,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_escape_of,
    write_bytes,
    write_text,
)

pytestmark = pytest.mark.unit

ENTRY_B102 = {
    "path": "src/two.py",
    "rule_id": "B102",
    "reason": "reviewed two",
    "expiration": None,
}
ENTRY_B103 = {
    "path": "src/three.py",
    "rule_id": "B103",
    "reason": "reviewed three",
    "expiration": None,
}
# What the edited text still holds as suppressions when only B102 is commented out.
IN_FORCE_WITHOUT_B102 = [
    ("B101", "src/one.py", "reviewed one"),
    ("B103", "src/three.py", "reviewed three"),
]


def _report_dict(entries):
    return {
        "summary": {
            "total_suppressions": 3,
            "used_suppressions": 3 - len(entries),
            "unused_suppressions": len(entries),
        },
        "unused_suppressions": entries,
    }


@pytest.fixture
def cfg(tmp_path: Path) -> Path:
    path = tmp_path / ".ash.yaml"
    write_text(path, COMMENTED_CONFIG)
    return path


@pytest.fixture
def report_path(tmp_path: Path) -> Path:
    directory = tmp_path / ".ash" / "ash_output" / "reports"
    directory.mkdir(parents=True)
    return directory / "ash.unused-suppressions.json"


def _write_report(report_path: Path, document) -> None:
    write_text(report_path, json.dumps(document))


def _fix(cfg: Path):
    return ConfigLinter.fix_unused_suppressions(cfg)


def _lint_messages(cfg: Path):
    result = ConfigLinter.lint(cfg, check_unused=True)
    return [issue.message for issue in result.issues]


def _assert_only_b102_is_commented_out(content: str) -> None:
    """The edit took: B102's first line is a comment now, and the suppressions the
    edited text still holds are B101 and B103, as they were written. A commented-out
    entry keeps its text after the comment marker, so the paths of the others being
    in the text proves nothing about the edit."""
    lines = [line.strip() for line in content.splitlines()]
    assert "# - rule_id: B102" in lines, content
    suppressions = yaml.safe_load(content)["global_settings"]["suppressions"]
    assert rule_fields(suppressions) == IN_FORCE_WITHOUT_B102


def test_the_edit_comments_out_the_unused_entry_and_keeps_every_other_line(
    cfg, report_path
):
    _write_report(report_path, _report_dict([ENTRY_B102]))
    content, fixed, _ = _fix(cfg)
    assert len(fixed) == 1
    before = COMMENTED_CONFIG.splitlines()
    after = content.splitlines()
    # Lines 1-9 (up to B101's end) and 13-17 are byte-equal before and after.
    assert after[:9] == before[:9]
    assert after[-5:] == before[-5:]
    _assert_only_b102_is_commented_out(content)


@pytest.mark.parametrize(
    "document",
    [
        pytest.param({"unused_suppressions": {"a": 1}}, id="member-is-an-object"),
        pytest.param([ENTRY_B102], id="document-is-a-list"),
    ],
)
def test_a_report_that_is_not_a_report_is_refused_whole_and_lint_names_it(
    cfg, report_path, document
):
    before = cfg.read_bytes()
    _write_report(report_path, document)
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before
    assert any("Failed to read unused suppressions" in m for m in _lint_messages(cfg))


@pytest.mark.parametrize(
    "document",
    [
        pytest.param({"summary": {}}, id="member-missing"),
        pytest.param({"unused_suppressions": []}, id="member-empty"),
    ],
)
def test_a_report_that_lists_nothing_comments_nothing_out(cfg, report_path, document):
    before = cfg.read_bytes()
    _write_report(report_path, document)
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before
    assert not any("Failed to read" in m for m in _lint_messages(cfg))


def test_a_truncated_report_comments_nothing_out_and_lint_names_it(cfg, report_path):
    before = cfg.read_bytes()
    text = json.dumps(_report_dict([ENTRY_B102]))
    write_text(report_path, text[: text.index("src/two") + 3])
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before
    assert any("Failed to read unused suppressions" in m for m in _lint_messages(cfg))


def test_a_report_that_does_not_decode_comments_nothing_out(cfg, report_path):
    before = cfg.read_bytes()
    write_bytes(
        report_path,
        b'{"unused_suppressions": [{"path": "' + bytes([0xFF, 0xFA]) + b'"}]}',
    )
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before
    assert any("Failed to read unused suppressions" in m for m in _lint_messages(cfg))


def test_an_entry_with_a_lone_surrogate_rule_matches_nothing_and_leaves_the_rest(
    cfg, report_path
):
    before = cfg.read_bytes()
    escaped = json_escape_of(chr(0xD800))
    text = json.dumps(_report_dict([ENTRY_B102])).replace(
        '"rule_id": "B102"', '"rule_id": "B102' + escaped + '"'
    )
    write_text(report_path, text)
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before


def test_an_unknown_top_level_member_in_the_report_is_ignored(cfg, report_path):
    document = _report_dict([ENTRY_B102])
    document["generated_by"] = "demo"
    _write_report(report_path, document)
    _, fixed, _ = _fix(cfg)
    assert len(fixed) == 1
    assert not any("Failed to read" in m for m in _lint_messages(cfg))


def test_a_large_reason_in_an_entry_is_read_and_the_entry_is_still_fixed(
    cfg, report_path
):
    # An entry is matched by its rule and path, not by its reason.
    entry = dict(ENTRY_B102, reason="x" * (2 * 1024 * 1024))
    _write_report(report_path, _report_dict([entry]))
    content, fixed, _ = _fix(cfg)
    assert len(fixed) == 1
    _assert_only_b102_is_commented_out(content)


def test_a_repeated_unused_suppressions_key_is_refused_and_nothing_is_edited(
    cfg, report_path
):
    before = cfg.read_bytes()
    first = json.dumps([ENTRY_B102])
    second = json.dumps([ENTRY_B103])
    write_text(
        report_path,
        '{"unused_suppressions": ' + first + ', "unused_suppressions": ' + second + "}",
    )
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before
    messages = _lint_messages(cfg)
    joined = " ".join(messages)
    assert "unused_suppressions" in joined
    assert "more than once" in joined


def test_an_entry_that_is_not_a_suppression_is_named_and_the_others_stay_offered(
    cfg, report_path
):
    _write_report(report_path, _report_dict([CANARY, ENTRY_B103]))
    result = ConfigLinter.lint(cfg, check_unused=True)
    named = [i for i in result.issues if "is not a suppression" in i.message]
    assert len(named) == 1
    assert "unused_suppressions[0]" in named[0].message
    assert named[0].severity == LintSeverity.WARNING
    assert named[0].category == LintCategory.SUPPRESSION_UNUSED
    joined = "\n".join(i.message for i in result.issues)
    assert "src/three.py" in joined
    assert CANARY not in joined
    _, fixed, _ = _fix(cfg)
    assert len(fixed) == 1


def test_a_config_that_is_a_directory_is_refused(tmp_path, report_path):
    directory = tmp_path / "config-dir"
    directory.mkdir()
    _write_report(report_path, _report_dict([ENTRY_B102]))
    with pytest.raises((ValueError, OSError)):
        ConfigLinter.fix_unused_suppressions(directory)


def test_a_json_config_cannot_hold_a_comment_and_is_refused(tmp_path):
    path = tmp_path / ".ash.json"
    write_text(path, json.dumps({"project_name": "demo"}))
    before = path.read_bytes()
    with pytest.raises((ValueError, OSError)):
        ConfigLinter.fix_unused_suppressions(path)
    assert path.read_bytes() == before


_ENTRY_LINES = "    - rule_id: B102\n      path: src/two.py\n      reason: r\n"


@pytest.mark.parametrize(
    ("config_text", "reason"),
    [
        pytest.param(
            "project_name: demo\nglobal_settings:\n  suppressions:"
            " [{rule_id: B102, path: src/two.py, reason: r}]\n",
            "flow sequence",
            id="flow-sequence",
        ),
        pytest.param(
            "project_name: demo\nglobal_settings:\n  suppressions: &s\n" + _ENTRY_LINES,
            "anchored",
            id="anchor-on-the-list",
        ),
        pytest.param(
            "project_name: demo\nglobal_settings:\n  suppressions: !!seq\n"
            + _ENTRY_LINES,
            "tag",
            id="tag-on-the-list",
        ),
    ],
)
def test_a_list_the_text_edit_cannot_edit_safely_is_refused_by_name(
    tmp_path, report_path, config_text, reason
):
    path = tmp_path / ".ash.yaml"
    write_text(path, config_text)
    before = path.read_bytes()
    _write_report(report_path, _report_dict([ENTRY_B102]))
    with pytest.raises(UnusedSuppressionsNotEditable, match=reason):
        _fix(path)
    assert path.read_bytes() == before


# A key written twice is refused when the config is read, before the text edit has
# a list to look at, so the edit's own refusal above is never reached for it: lint
# reports an error that blocks a scan and names the key, the fix returns no content
# and no issue, and the file keeps every byte.
@pytest.mark.parametrize(
    ("config_text", "key"),
    [
        pytest.param(
            "project_name: demo\nglobal_settings:\n  severity_threshold: LOW\n"
            "global_settings:\n  suppressions:\n" + _ENTRY_LINES,
            "global_settings",
            id="repeated-global-settings",
        ),
        pytest.param(
            "project_name: demo\nglobal_settings:\n  suppressions: []\n"
            "  suppressions:\n" + _ENTRY_LINES,
            "suppressions",
            id="repeated-suppressions",
        ),
    ],
)
def test_a_config_that_writes_a_key_twice_is_refused_when_read_and_left_as_written(
    tmp_path, report_path, config_text, key
):
    path = tmp_path / ".ash.yaml"
    write_text(path, config_text)
    before = path.read_bytes()
    _write_report(report_path, _report_dict([ENTRY_B102]))

    result = ConfigLinter.lint(path, check_unused=True)
    refusals = [i for i in result.issues if i.category == LintCategory.SYNTAX_ERROR]
    assert len(refusals) == 1, [i.message for i in result.issues]
    assert refusals[0].severity == LintSeverity.ERROR
    assert refusals[0].blocks_scan is True
    assert f"key '{key}' appears more than once" in refusals[0].message

    content, fixed, _ = _fix(path)
    assert content is None
    assert fixed == []
    assert path.read_bytes() == before


def test_a_report_that_lists_scanners_that_did_not_run_comments_nothing_out(
    cfg, report_path
):
    before = cfg.read_bytes()
    document = _report_dict([ENTRY_B102])
    document["scanners_not_run"] = ["bandit"]
    _write_report(report_path, document)
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before


def test_a_report_of_a_scan_that_evaluated_no_suppression_comments_nothing_out(
    cfg, report_path
):
    before = cfg.read_bytes()
    document = _report_dict([ENTRY_B102])
    document["not_evaluated"] = True
    _write_report(report_path, document)
    content, fixed, _ = _fix(cfg)
    assert fixed == []
    assert content.encode("utf-8") == before


# One suppression in force and a twin of it that sets a scope: the same path and
# rule, told apart only by the scope the id of each ends with.
TWINS_CONFIG = (
    "project_name: twins\n"
    "global_settings:\n"
    "  suppressions:\n"
    "    - path: t/*.py\n"
    "      rule_id: SECRET-AWS-ACCESS-KEY\n"
    "      reason: used unscoped entry\n"
    "    - path: t/*.py\n"
    "      rule_id: SECRET-AWS-ACCESS-KEY\n"
    "      reason: unused resource scope\n"
    "      scope:\n"
    "        resource_id: Stack/Thing/Resource\n"
)
# The report's entry for the scoped twin, as a scan of this version writes it.
UNUSED_SCOPED_TWIN = {
    "path": "t/*.py",
    "rule_id": "SECRET-AWS-ACCESS-KEY",
    "reason": "unused resource scope",
    "scope": {"resource_id": "Stack/Thing/Resource"},
}


def _twins_report(entries):
    return {
        "summary": {
            "total_suppressions": 2,
            "used_suppressions": 2 - len(entries),
            "unused_suppressions": len(entries),
        },
        "unused_suppressions": entries,
    }


def test_a_report_with_no_scope_never_comments_out_the_used_entry(
    tmp_path, report_path
):
    """B3. The id the fixer rebuilds from a report entry ends with the entry's
    scope. A report that lists the scoped twin without it names the used, unscoped
    entry, so the fixer comments that one out and leaves the entry the report
    meant in force. A report an earlier ASH version wrote, a cached CI artifact
    or one cut down by hand has no scope: the fixer refuses it, naming scope, and
    the entry in force stays as written."""
    config = tmp_path / ".ash.yaml"
    write_text(config, TWINS_CONFIG)
    before = config.read_bytes()
    listed = dict(UNUSED_SCOPED_TWIN)
    del listed["scope"]
    _write_report(report_path, _twins_report([listed]))
    with pytest.raises(UnusedSuppressionsNotEditable, match="scope"):
        ConfigLinter.fix_unused_suppressions(config, report_path=report_path)
    assert config.read_bytes() == before
    settings = yaml.safe_load(config.read_bytes())["global_settings"]
    assert settings["suppressions"][0]["reason"] == "used unscoped entry"


def test_a_report_that_carries_the_scope_comments_out_only_the_scoped_twin(
    tmp_path, report_path
):
    """B3 control. The same config and a report written with the scope: the fixer
    comments out the scoped twin the report lists and keeps the used entry."""
    config = tmp_path / ".ash.yaml"
    write_text(config, TWINS_CONFIG)
    _write_report(report_path, _twins_report([UNUSED_SCOPED_TWIN]))
    content, fixed, _ = ConfigLinter.fix_unused_suppressions(
        config, report_path=report_path
    )
    assert content is not None, fixed
    assert [issue.path for issue in fixed] == ["global_settings.suppressions[1]"]
    lines = content.splitlines()
    assert "      reason: used unscoped entry" in lines
    assert not any(line.strip() == "reason: unused resource scope" for line in lines)
