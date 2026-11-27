"""A child config's list replaces the list its bases set: the rule holds and the
entries it leaves out are named."""

import json
import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import ASHConfigValidationError
from tests.unit.data_loss.dl_kit.dl_mutations import (
    dl_settings,
    example_dir,
    sibling_lists,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

#: A key holding a newline. YAML reads one from a double-quoted scalar's escape
#: (a newline written inside the quotes is folded to a space), and the warning
#: shows it as that escape's hex form, a backslash then x0a.
NEWLINE_KEY = "dl" + chr(10) + "key"
NEWLINE_KEY_SHOWN = "dl" + chr(92) + "x0akey"

BASE = """\
project_name: dl-base
global_settings:
  severity_threshold: LOW
  suppressions:
    - {rule_id: B101, path: "tests/**", reason: "asserts in tests"}
    - {rule_id: B105, path: "src/settings.py", reason: "known constant"}
    - {rule_id: B603, path: "scripts/**", reason: "trusted input"}
"""

CHILD = """\
extends: base.yaml
global_settings:
  suppressions:
    - {rule_id: B602, path: "tools/**", reason: "reviewed"}
"""


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _rule_ids(config):
    return [s.rule_id for s in config.global_settings.suppressions]


def _positions_phrase(positions):
    """The positions as the report writes them: "position 4", "positions 1 and
    4", "positions 0, 1 and 4"."""
    shown = [str(position) for position in positions]
    if len(shown) == 1:
        return f"position {shown[0]}"
    return f"positions {', '.join(shown[:-1])} and {shown[-1]}"


def test_control_a_child_that_adds_no_list_keeps_the_base_list_whole(tmp_path, capture):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nglobal_settings:\n  severity_threshold: HIGH\n",
    )

    config = resolve_config(source_dir=tmp_path)

    assert _rule_ids(config) == ["B101", "B105", "B603"]
    assert config.project_name == "dl-base"
    assert_no_ash_warning(capture)


def test_missing_field_a_child_without_the_list_keeps_the_bases(tmp_path, capture):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(tmp_path / ".ash.yaml", "extends: base.yaml\nglobal_settings: {}\n")

    config = resolve_config(source_dir=tmp_path)

    assert _rule_ids(config) == ["B101", "B105", "B603"]
    assert config.global_settings.severity_threshold == "LOW"
    assert config.project_name == "dl-base"
    assert_no_ash_warning(capture)


def test_empty_field_an_empty_child_list_is_the_rule_and_is_reported(tmp_path, capture):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nglobal_settings:\n  suppressions: []\n",
    )

    config = resolve_config(source_dir=tmp_path)

    assert _rule_ids(config) == []
    assert config.global_settings.severity_threshold == "LOW"
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "/global_settings/suppressions",
        "3 of the 3 entries",
        "positions 0, 1 and 2",
    )


def test_repeated_key_the_child_list_replaces_the_base_list_and_says_so(
    tmp_path, capture
):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(tmp_path / ".ash.yaml", CHILD)

    config = resolve_config(source_dir=tmp_path)

    assert _rule_ids(config) == ["B602"]
    assert config.global_settings.severity_threshold == "LOW"
    assert config.project_name == "dl-base"
    assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "/global_settings/suppressions",
        "3 of the 3 entries",
        "positions 0, 1 and 2",
        "patch add at /global_settings/suppressions/-",
    )


def test_repeated_key_the_report_is_made_once_for_one_resolution(tmp_path, capture):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(tmp_path / ".ash.yaml", CHILD)

    resolve_config(source_dir=tmp_path)

    mentions = [
        record
        for record in ash_warnings(capture)
        if "/global_settings/suppressions" in record.getMessage()
    ]
    assert len(mentions) == 1


def test_repeated_key_a_later_base_replaces_an_earlier_bases_list(tmp_path, capture):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(
        tmp_path / "base2.yaml",
        "global_settings:\n  suppressions:\n"
        '    - {rule_id: B404, path: "x/**", reason: "second"}\n',
    )
    write_text(tmp_path / ".ash.yaml", "extends: [base.yaml, base2.yaml]\n")

    config = resolve_config(source_dir=tmp_path)

    assert _rule_ids(config) == ["B404"]
    record = assert_ash_warning_naming(
        capture,
        "Base config ",
        "base2.yaml",
        "extended by",
        "an earlier base",
        "3 of the 3 entries",
    )
    # base2's own patch is applied inside base2, before it is merged over base.yaml,
    # so the patch that keeps base.yaml's entries belongs in the extending file.
    assert re.search(
        r"patch add at /global_settings/suppressions/- in \S*\.ash\.yaml\.",
        record.getMessage(),
    )


def test_a_child_list_that_repeats_every_base_entry_loses_nothing(tmp_path, capture):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nglobal_settings:\n  suppressions:\n"
        '    - {rule_id: B101, path: "tests/**", reason: "asserts in tests"}\n'
        '    - {rule_id: B105, path: "src/settings.py", reason: "known constant"}\n'
        '    - {rule_id: B603, path: "scripts/**", reason: "trusted input"}\n'
        '    - {rule_id: B602, path: "tools/**", reason: "reviewed"}\n',
    )

    config = resolve_config(source_dir=tmp_path)

    assert _rule_ids(config) == ["B101", "B105", "B603", "B602"]
    assert_no_ash_warning(capture)


def test_wrong_type_a_string_over_the_base_list_is_refused(tmp_path):
    write_text(tmp_path / "base.yaml", BASE)
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nglobal_settings:\n  suppressions: B101\n",
    )

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(source_dir=tmp_path)

    assert "suppressions" in str(excinfo.value)


def test_unknown_field_a_list_under_a_key_the_model_does_not_read_is_reported(
    tmp_path, capture
):
    write_text(
        tmp_path / "base.yaml",
        "scanners:\n  not-loaded:\n    options:\n      paths: [a, b, c]\n",
    )
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nscanners:\n  not-loaded:\n    options:\n      paths: [d]\n",
    )

    resolve_config(source_dir=tmp_path)

    assert_ash_warning_naming(
        capture, ".ash.yaml", "/scanners/not-loaded/options/paths", "3 of the 3 entries"
    )


def test_unknown_field_a_key_holding_a_newline_is_named_on_one_line(tmp_path, capture):
    quoted = json.dumps(NEWLINE_KEY)
    write_text(
        tmp_path / "base.yaml",
        f"scanners:\n  not-loaded:\n    options:\n      {quoted}: [a, b, c]\n",
    )
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\n"
        f"scanners:\n  not-loaded:\n    options:\n      {quoted}: [d]\n",
    )

    resolve_config(source_dir=tmp_path)

    record = assert_ash_warning_naming(
        capture,
        ".ash.yaml",
        "/scanners/not-loaded/options/" + NEWLINE_KEY_SHOWN,
        "3 of the 3 entries",
    )
    assert chr(10) not in record.getMessage()


def test_unknown_field_a_slashed_key_read_from_the_environment_is_not_printed_in_a_pointer(
    tmp_path, capture, monkeypatch
):
    # A pointer writes "/" in a key as "~1" and "~" as "~0": a value held there
    # is a value the message must not print in either spelling.
    slashed = "dl-planted/slashed~value"
    monkeypatch.setenv("ASH_DL_CHAIN_LABEL", slashed)
    write_text(
        tmp_path / "base.yaml",
        f'scanners:\n  not-loaded:\n    options:\n      "{slashed}": [a, b, c]\n',
    )
    write_text(
        tmp_path / ".ash.yaml",
        "extends: base.yaml\nscanners:\n  not-loaded:\n    options:\n"
        "      ${ASH_DL_CHAIN_LABEL}: [d]\n",
    )

    resolve_config(source_dir=tmp_path)

    record = assert_ash_warning_naming(capture, ".ash.yaml", "3 of the 3 entries")
    for spelling in (slashed, "dl-planted~1slashed~0value"):
        assert spelling not in record.getMessage()
        assert_not_echoed(ash_messages(capture), spelling)


@given(
    base=sibling_lists(
        st.builds(
            lambda n: {
                "rule_id": f"B{n}",
                "path": f"src/m{n}.py",
                "reason": "reviewed",
            },
            st.integers(100, 999),
        )
    ),
    keep=st.lists(st.booleans(), min_size=6, max_size=6),
    extra=st.integers(0, 2),
)
@dl_settings(uses_tmp_path=True)
def test_the_report_names_exactly_the_base_entries_the_child_leaves_out(
    tmp_path, capture, base, keep, extra
):
    capture.clear()
    work = example_dir(tmp_path)
    kept = [entry for entry, flag in zip(base, keep) if flag]
    added = [
        {"rule_id": f"B{n}", "path": f"new/{n}.py", "reason": "added"}
        for n in range(1000, 1000 + extra)
    ]
    child_list = kept + added
    lines = "".join(
        f'    - {{rule_id: {e["rule_id"]}, path: "{e["path"]}", reason: "{e["reason"]}"}}\n'
        for e in base
    )
    child_lines = "".join(
        f'    - {{rule_id: {e["rule_id"]}, path: "{e["path"]}", reason: "{e["reason"]}"}}\n'
        for e in child_list
    )
    write_text(work / "base.yaml", "global_settings:\n  suppressions:\n" + lines)
    write_text(
        work / ".ash.yaml",
        "extends: base.yaml\nglobal_settings:\n  suppressions:"
        + ("\n" + child_lines if child_list else " []\n"),
    )

    config = resolve_config(source_dir=work)

    assert _rule_ids(config) == [e["rule_id"] for e in child_list]
    left_out = [i for i, entry in enumerate(base) if entry not in child_list]
    if left_out:
        assert_ash_warning_naming(
            capture,
            ".ash.yaml",
            "/global_settings/suppressions",
            f"{len(left_out)} of the {len(base)} entries there are not read "
            f"({_positions_phrase(left_out)})",
        )
    else:
        assert_no_ash_warning(capture)
