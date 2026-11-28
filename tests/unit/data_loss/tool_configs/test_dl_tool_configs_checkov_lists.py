"""One bad entry of the operator's checkov config lists must not drop the others."""

from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
    CheckovScanner,
    CheckovScannerConfig,
    CheckovScannerConfigOptions,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    dl_settings,
    example_dir,
    sibling_lists,
    yaml_text,
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import operator_file, scan_context

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("no_tool_probes")]

_FRAMEWORKS = ["terraform", "cloudformation", "kubernetes"]
_SKIP_FRAMEWORKS = ["secrets", "sca_package", "sca_image"]
_SKIP_PATHS = ["vendored/", "generated/", "examples/"]

_FIXTURE = yaml_text(
    {
        "framework": _FRAMEWORKS,
        "skip-framework": _SKIP_FRAMEWORKS,
        "skip-path": _SKIP_PATHS,
    }
)


def _list_text(key: str, items: list) -> str:
    """A block list written by hand so a bad item can be a bare token."""
    rows = [f"{key}:"]
    for item in items:
        rows.append(f"  - {item}" if item != "" else "  -")
    return "\n".join(rows) + "\n"


def _build(tmp_path: Path, content, **options) -> CheckovScanner:
    path = operator_file(tmp_path, ".checkov.yaml", content)
    return CheckovScanner(
        context=scan_context(tmp_path, config=AshConfig()),
        config=CheckovScannerConfig(
            options=CheckovScannerConfigOptions(config_file=str(path), **options)
        ),
    )


def _values(scanner: CheckovScanner, key: str) -> list:
    return [a.value for a in scanner.args.extra_args if a.key == key]


def _skip_paths(scanner: CheckovScanner) -> list:
    prefix = "--skip-path="
    return [
        a.key[len(prefix) :]
        for a in scanner.args.extra_args
        if a.key.startswith(prefix)
    ]


def test_control_the_fixture_is_folded_as_written(tmp_path, capture):
    scanner = _build(tmp_path, _FIXTURE)
    assert _values(scanner, "--framework") == _FRAMEWORKS
    skipped = _values(scanner, "--skip-framework")
    assert [s for s in skipped if s in _SKIP_FRAMEWORKS] == _SKIP_FRAMEWORKS
    assert _skip_paths(scanner)[:3] == _SKIP_PATHS
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("", id="null"),
        pytest.param("yes", id="yes-word"),
        pytest.param("5", id="number"),
        pytest.param("{note: " + CANARY + "}", id="mapping"),
    ],
)
def test_a_non_text_framework_entry_is_named_and_the_list_is_not_applied(
    tmp_path, capture, token
):
    # The framework list narrows what checkov scans, so one bad entry leaves
    # the whole list unapplied (--framework all, as before) and is named.
    scanner = _build(
        tmp_path, _list_text("framework", ["terraform", token, "kubernetes"])
    )
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(
        capture, ".checkov.yaml", "'framework'", "entry 2", "list is not applied"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_null_skip_framework_entry_is_named_and_the_rest_stay(tmp_path, capture):
    text = _list_text("skip-framework", ["secrets", "", "sca_image"])
    scanner = _build(tmp_path, text)
    skipped = _values(scanner, "--skip-framework")
    assert "secrets" in skipped and "sca_image" in skipped
    assert_ash_warning_naming(capture, "'skip-framework'", "entry 2")


def test_a_number_in_skip_path_is_named_and_the_rest_stay(tmp_path, capture):
    text = _list_text("skip-path", ["vendored/", "5", "examples/"])
    scanner = _build(tmp_path, text)
    assert _skip_paths(scanner)[:2] == ["vendored/", "examples/"]
    assert_ash_warning_naming(capture, "'skip-path'", "entry 2")


def test_a_framework_mapping_is_named_and_the_default_applies(tmp_path, capture):
    scanner = _build(tmp_path, "framework:\n  terraform: true\n")
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(capture, "'framework'", "neither a list nor a string")


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param('""', id="empty"),
        pytest.param('"  "', id="whitespace"),
    ],
)
def test_a_blank_framework_entry_leaves_the_list_unapplied_like_a_null(
    tmp_path, capture, entry
):
    # The list narrows what checkov scans, so a blank entry, which is as unknown
    # as a null one (a template can leave either), leaves the whole list
    # unapplied instead of narrowing the scan to the other entries.
    scanner = _build(
        tmp_path, _list_text("framework", ["terraform", entry, "kubernetes"])
    )
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(
        capture, ".checkov.yaml", "'framework'", "entry 2", "not applied"
    )


def test_a_blank_excluded_path_entry_is_named_and_left_out(tmp_path, capture):
    text = _list_text("skip-path", ["a/", '"  "', "b/"])
    scanner = _build(tmp_path, text)
    assert _skip_paths(scanner)[:2] == ["a/", "b/"]
    assert_ash_warning_naming(capture, "'skip-path'", "entry 2", "is empty")


def test_a_blank_entry_ahead_of_a_non_text_one_does_not_say_the_others_are_passed(
    tmp_path, capture
):
    # Whether the list is applied is decided before any entry is named, so the
    # blank entry's message does not promise that the other entries are passed.
    scanner = _build(
        tmp_path, _list_text("framework", ["terraform", '""', "5", "kubernetes"])
    )
    assert [m for m in captured_messages(capture) if "the other entries are" in m] == []
    assert _values(scanner, "--framework") == ["all"]
    for entry in (2, 3):
        assert_ash_warning_naming(
            capture, ".checkov.yaml", "'framework'", f"entry {entry}", "not applied"
        )


def test_a_file_framework_list_is_not_read_when_the_option_names_frameworks(
    tmp_path, capture
):
    # With the option off its default, ASH passes the option's frameworks and
    # the file's list is never used, so a bad entry in it is not named and no
    # warning says that checkov runs with its default.
    scanner = _build(
        tmp_path,
        _list_text("framework", ["terraform", "5", "kubernetes"]),
        frameworks=["helm", "dockerfile"],
    )
    assert _values(scanner, "--framework") == ["helm", "dockerfile"]
    assert [m for m in captured_messages(capture) if "runs with its default" in m] == []
    assert_no_ash_warning(capture)


def test_an_unknown_framework_name_is_kept_as_written(tmp_path, capture):
    scanner = _build(
        tmp_path, _list_text("framework", ["terraform", "terraformm", "kubernetes"])
    )
    assert _values(scanner, "--framework") == ["terraform", "terraformm", "kubernetes"]


def test_a_date_no_calendar_has_is_named(tmp_path, capture):
    scanner = _build(tmp_path, _FIXTURE + "note: 2001-13-45\n")
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(capture, ".checkov.yaml", "names no day")


def test_undecodable_bytes_are_named_without_echo(tmp_path, capture):
    data = ("framework: [terraform]\n# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n"
    scanner = _build(tmp_path, data)
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(capture, ".checkov.yaml", "not UTF-8", "line 2")
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_framework_key_is_named_and_the_last_wins(tmp_path, capture):
    text = yaml_text_with_repeated_key(
        {"framework": ["terraform"]}, "/framework", ["cloudformation", "kubernetes"]
    )
    scanner = _build(tmp_path, text)
    assert _values(scanner, "--framework") == ["cloudformation", "kubernetes"]
    assert_ash_warning_naming(capture, ".checkov.yaml", "'framework'", "more than once")


def test_a_truncated_file_is_named_with_its_line(tmp_path, capture):
    quoted = 'framework:\n  - "terraform"\n  - "cloudformation"\n  - "kubernetes"\n'
    cut = cut_inside(quoted, '"kubernetes"')
    with pytest.raises(yaml.YAMLError) as caught:
        yaml.safe_load(cut)
    line = caught.value.problem_mark.line + 1
    scanner = _build(tmp_path, cut)
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(capture, ".checkov.yaml", f"line {line}")


def test_an_unknown_top_level_key_draws_no_warning(tmp_path, capture):
    scanner = _build(tmp_path, _FIXTURE + "frameworks:\n  - helm\n")
    assert _values(scanner, "--framework") == _FRAMEWORKS
    assert_no_ash_warning(capture)


def test_a_file_nested_past_the_reader_is_named_not_raised(tmp_path, capture):
    scanner = _build(tmp_path, _FIXTURE + "deep: " + "[" * 3000 + "]" * 3000 + "\n")
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(capture, ".checkov.yaml", "nests deeper")


@dl_settings(uses_tmp_path=True, max_examples=20)
@given(
    names=sibling_lists(
        st.sampled_from(
            ["terraform", "cloudformation", "kubernetes", "helm", "dockerfile", "arm"]
        )
    ),
    bad=st.integers(min_value=0, max_value=5),
    token=st.sampled_from(["", '""', "yes", "5", "{note: " + CANARY + "}"]),
)
def test_a_bad_entry_leaves_the_whole_framework_list_unapplied(
    tmp_path, capture, names, bad, token
):
    # One entry that is not text leaves the file's whole framework list
    # unapplied, because a list that narrows the scan must not be applied in
    # part. The operator is told: a warning names the file, the key and the
    # entry's position.
    index = bad % len(names)
    items = list(names)
    items[index] = token
    capture.clear()
    scanner = _build(example_dir(tmp_path), _list_text("framework", items))
    assert _values(scanner, "--framework") == ["all"]
    assert_ash_warning_naming(
        capture, ".checkov.yaml", "'framework'", f"entry {index + 1}", "not applied"
    )
    assert_not_echoed(ash_messages(capture))
