"""One bad element of pnpm-workspace.yaml must not drop its auditConfig or globs."""

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.utils.package_manager_child import (
    _pnpm_workspace_copy,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    dl_settings,
    sibling_lists,
    yaml_text,
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
)

pytestmark = [pytest.mark.unit]

_GLOBS = ["apps/*", "libs/*", "tools/*"]
_CVES = ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]
_AUDIT = {"ignoreCves": _CVES}
_DOC = {"packages": _GLOBS, "auditConfig": _AUDIT}


def _copy(document_or_bytes, *, ignore_suppressions=False) -> dict:
    data = (
        document_or_bytes
        if isinstance(document_or_bytes, bytes)
        else yaml_text(document_or_bytes).encode("utf-8")
    )
    out = _pnpm_workspace_copy(data, ignore_suppressions=ignore_suppressions)
    return yaml.safe_load(out)


def test_control_the_fixture_is_copied_as_written(capture):
    assert _copy(_DOC) == {"auditConfig": _AUDIT, "packages": _GLOBS}
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(None, id="null"),
        pytest.param(5, id="number"),
        pytest.param({"note": CANARY}, id="mapping"),
    ],
)
def test_a_non_text_glob_is_named_and_the_others_stay(capture, bad):
    globs = list(_GLOBS)
    globs[1] = bad
    copied = _copy({"packages": globs, "auditConfig": _AUDIT})
    assert copied["auditConfig"] == _AUDIT
    assert_siblings_survive(_GLOBS, copied["packages"], bad_index=1)
    assert_ash_warning_naming(capture, "pnpm-workspace.yaml", "packages", "entry 2")
    assert_not_echoed(ash_messages(capture))


def test_a_packages_mapping_is_named_and_the_package_is_named(capture):
    copied = _copy({"packages": {"apps": 1}, "auditConfig": _AUDIT})
    assert copied == {"auditConfig": _AUDIT, "packages": ["."]}
    assert_ash_warning_naming(capture, "packages", "not a list")


def test_a_list_document_is_named(capture):
    assert _copy(["a", "b"]) == {"packages": ["."]}
    assert_ash_warning_naming(capture, "pnpm-workspace.yaml", "not a mapping")


def test_no_packages_key_names_the_package_itself(capture):
    assert _copy({"auditConfig": _AUDIT}) == {"auditConfig": _AUDIT, "packages": ["."]}


def test_an_empty_glob_is_left_out_and_reported_at_warning(capture):
    globs = list(_GLOBS)
    globs[1] = ""
    copied = _copy({"packages": globs, "auditConfig": _AUDIT})
    assert copied["packages"] == ["apps/*", "tools/*"]
    assert_ash_warning_naming(capture, "member glob", "is empty")


def test_a_date_no_calendar_has_is_named(capture):
    text = yaml_text(_DOC) + "note: 2001-13-45\n"
    assert _copy(text.encode()) == {"packages": ["."]}
    assert_ash_warning_naming(capture, "pnpm-workspace.yaml", "names no day")


@pytest.mark.parametrize(
    "glob, reason",
    [
        pytest.param("../outside/*", "parent step", id="parent"),
        pytest.param("/srv/shared/*", "absolute", id="absolute"),
        pytest.param("{a,b}/*", "brace group", id="brace"),
    ],
)
def test_a_refused_glob_is_reported_at_warning(capture, glob, reason):
    globs = list(_GLOBS)
    globs[1] = glob
    copied = _copy({"packages": globs, "auditConfig": _AUDIT})
    assert copied["packages"] == ["apps/*", "tools/*"]
    assert_ash_warning_naming(capture, "member glob", reason)


def test_a_negation_glob_that_leaves_the_package_is_reported(capture):
    globs = list(_GLOBS)
    globs[1] = "!../x"
    copied = _copy({"packages": globs, "auditConfig": _AUDIT})
    assert copied["packages"] == ["apps/*", "tools/*"]
    assert_ash_warning_naming(capture, "member glob", "negation")


def test_undecodable_bytes_keep_the_drop_and_are_named(capture):
    data = (
        ("# " + CANARY).encode() + UNDECODABLE_UTF8 + b"\n" + yaml_text(_DOC).encode()
    )
    copied = _copy(data)
    # An auditConfig ignore list narrows the audit: the file keeps today's drop
    # and is reported.
    assert copied == {"packages": ["."]}
    assert_ash_warning_naming(
        capture,
        "pnpm-workspace.yaml",
        "not UTF-8",
        "line 1",
        "auditConfig ignore entries are not applied",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_audit_config_is_named_and_the_last_wins(capture):
    text = yaml_text_with_repeated_key(
        _DOC, "/auditConfig", {"ignoreCves": ["CVE-2020-0002", "CVE-2020-0003"]}
    )
    copied = _copy(text.encode())
    assert copied["auditConfig"] == {"ignoreCves": ["CVE-2020-0002", "CVE-2020-0003"]}
    assert_ash_warning_naming(capture, "'auditConfig'", "more than once")


def test_a_truncated_file_is_named_with_its_line(capture):
    quoted = 'packages:\n  - "apps/*"\n  - "libs/*"\n  - "tools/*"\n'
    cut = cut_inside(quoted, '"libs/*"')
    with pytest.raises(yaml.YAMLError) as caught:
        yaml.safe_load(cut)
    line = caught.value.problem_mark.line + 1
    assert _copy(cut.encode()) == {"packages": ["."]}
    assert_ash_warning_naming(capture, "pnpm-workspace.yaml", f"line {line}")


def test_an_unknown_key_stays_out_without_a_warning(capture):
    copied = _copy({**_DOC, "registry": "https://registry.example/"})
    assert copied == {"auditConfig": _AUDIT, "packages": _GLOBS}
    assert_no_ash_warning(capture)


def test_a_file_nested_past_the_reader_is_named(capture):
    text = yaml_text(_DOC) + "deep: " + "[" * 3000 + "]" * 3000 + "\n"
    assert _copy(text.encode()) == {"packages": ["."]}
    assert_ash_warning_naming(capture, "pnpm-workspace.yaml", "nests deeper")


def test_ignore_suppressions_copies_nothing_even_with_a_bad_byte():
    data = b"# " + UNDECODABLE_UTF8 + b"\n" + yaml_text(_DOC).encode()
    out = _pnpm_workspace_copy(data, ignore_suppressions=True)
    assert yaml.safe_load(out) == {"packages": ["."]}


@dl_settings(uses_tmp_path=False, max_examples=25)
@given(
    globs=sibling_lists(
        st.sampled_from(
            ["apps/*", "libs/*", "tools/*", "packages/*", "services/*", "web/*"]
        )
    ),
    bad=st.integers(min_value=0, max_value=5),
    value=st.sampled_from([None, 5, True, {"note": CANARY}, ["nested"]]),
)
def test_the_bad_glob_decides_nothing_about_the_others(globs, bad, value):
    index = bad % len(globs)
    mutated = list(globs)
    mutated[index] = value
    copied = _copy({"packages": mutated, "auditConfig": _AUDIT})
    assert copied["auditConfig"] == _AUDIT
    assert copied["packages"] == [g for i, g in enumerate(globs) if i != index]
