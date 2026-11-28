"""A --config-overrides value that cannot be read as written is refused, naming
its key, and an override that lands on nothing is said.

Every case starts from a valid configuration, applies ONE out-of-spec override,
and checks that the refusal names the key and never the value, and that the
configuration is left as it was.
"""

import sys

import pytest

from automated_security_helper.config.resolve_config import (
    apply_config_overrides,
    load_config_file_for_run,
    resolve_config,
)
from automated_security_helper.core.exceptions import ASHConfigValidationError
from tests.unit.data_loss.config_yaml_model.dl_config_documents import (
    DOCUMENT,
    survivors,
    survivors_of,
    write_document,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, oversized_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def loaded(tmp_path, monkeypatch):
    path = write_document(tmp_path)
    monkeypatch.chdir(tmp_path)
    config = load_config_file_for_run(path)[1]
    return path, config, config.model_dump(mode="json", by_alias=True)


def _through_both_routes(loaded, tmp_path, override):
    """The two ways an override reaches a scan: applied to a loaded config, and
    given to resolve_config as the operator's override."""
    path, config, _ = loaded

    def apply():
        return apply_config_overrides(config, [override])

    def operator():
        return resolve_config(
            path,
            source_dir=tmp_path,
            fallback_to_default=False,
            config_overrides=[override],
        )

    return apply, operator


def _refused_on(route, loaded, tmp_path, override):
    """The refusal *override* gets on *route*, once it is shown that the call
    raised and that the refusal changed nothing: not the config file's bytes on
    either route, and, on the apply route, not the configuration it was applied
    to. The operator route loads a configuration of its own and never touches the
    loaded one, so that check is made on the apply route only."""
    path, config, dumped = loaded
    before = path.read_bytes()
    apply, operator = _through_both_routes(loaded, tmp_path, override)

    with pytest.raises(ASHConfigValidationError) as excinfo:
        {"apply": apply, "operator": operator}[route]()

    assert_bytes_unchanged(path, before)
    if route == "apply":
        assert config.model_dump(mode="json", by_alias=True) == dumped
        assert survivors(config) == survivors_of(DOCUMENT)
    return excinfo


_MAPPING_APPEND = 'global_settings+={"severity_threshold": "LOW"}'
_EMPTY_ITEM = "output_formats=[sarif,,html]"
# The second writing's value holds the canary: the parse refuses the repeat
# before any check of the value's type, so the refusal has no reason to quote it.
_REPEAT_OBJECT = (
    'mcp_resource_management={"max_concurrent_scans":5,'
    f'"max_concurrent_scans":"{CANARY}"}}'
)
_REPEAT_IN_LIST = (
    'global_settings.ignore_paths=[{"path":"dlcanary-a/","reason":"r","path":"b/"}]'
)


@pytest.mark.parametrize("route", ["apply", "operator"])
def test_an_append_onto_a_mapping_is_refused(loaded, tmp_path, route):
    excinfo = _refused_on(route, loaded, tmp_path, _MAPPING_APPEND)

    assert_refusal(
        excinfo,
        ASHConfigValidationError,
        "'global_settings+'",
        "'global_settings' holds a mapping, not a list",
    )
    assert "LOW" not in str(excinfo.value)


@pytest.mark.parametrize("route", ["apply", "operator"])
def test_an_empty_list_item_is_refused_naming_its_position(loaded, tmp_path, route):
    excinfo = _refused_on(route, loaded, tmp_path, _EMPTY_ITEM)

    assert_refusal(
        excinfo,
        ASHConfigValidationError,
        "Invalid config override: 'output_formats'",
        "empty item at position 2",
    )
    assert "html" not in str(excinfo.value)


def test_a_trailing_comma_in_a_list_loses_nothing(loaded):
    _, config, _ = loaded

    updated = apply_config_overrides(config, ["output_formats=[sarif, html,]"])

    assert [getattr(f, "value", f) for f in updated.output_formats] == ["sarif", "html"]


@pytest.mark.parametrize(
    "override, needles",
    [
        pytest.param(
            _REPEAT_OBJECT,
            (
                "Invalid config override: 'mcp_resource_management'",
                "key 'max_concurrent_scans' appears more than once at the top level",
            ),
            id="repeated-key-object",
        ),
        pytest.param(
            _REPEAT_IN_LIST,
            (
                "'global_settings.ignore_paths'",
                "key 'path' appears more than once in the object at /0",
            ),
            id="repeated-key-list",
        ),
    ],
)
@pytest.mark.parametrize("route", ["apply", "operator"])
def test_a_repeated_key_in_a_json_value_is_refused(
    loaded, tmp_path, route, override, needles
):
    excinfo = _refused_on(route, loaded, tmp_path, override)

    assert_refusal(excinfo, ASHConfigValidationError, *needles)
    assert_not_echoed([str(excinfo.value)])


@pytest.mark.parametrize(
    "route, needles",
    [
        pytest.param(
            "apply",
            (
                "Failed to apply the config override for 'global_settings.ignore_paths': ValueError",
            ),
            id="apply",
        ),
        pytest.param(
            "operator",
            (
                "Invalid config override: 'global_settings.ignore_paths'",
                "could not be read (ValueError)",
            ),
            id="operator",
        ),
    ],
)
def test_a_number_past_the_digit_limit_is_refused(loaded, tmp_path, route, needles):
    limit = sys.get_int_max_str_digits()
    if limit == 0:
        pytest.skip("this interpreter puts no limit on the digits of a number")
    override = "global_settings.ignore_paths=[" + "1" * (limit + 1) + "]"

    excinfo = _refused_on(route, loaded, tmp_path, override)

    assert_refusal(excinfo, ASHConfigValidationError, *needles)


@pytest.mark.parametrize(
    "route, needles",
    [
        pytest.param(
            "apply",
            ("Failed to apply the config override for 'project_name': RecursionError",),
            id="apply",
        ),
        pytest.param(
            "operator",
            (
                "Invalid config override: 'project_name'",
                "could not be read (RecursionError)",
            ),
            id="operator",
        ),
    ],
)
def test_nesting_past_the_recursion_limit_is_refused(loaded, tmp_path, route, needles):
    # Fixed, and far past every interpreter's limit. The JSON reader's own limit is
    # not the interpreter's on every version, so a depth only just past
    # sys.getrecursionlimit() is refused by the parse on some versions and by the
    # copy that anchors paths on others; this one is refused at the parse or at the
    # copy on every version.
    depth = max(sys.getrecursionlimit(), 50_000) + 100
    override = "project_name=" + "[" * depth + "]" * depth

    excinfo = _refused_on(route, loaded, tmp_path, override)

    assert_refusal(excinfo, ASHConfigValidationError, *needles)


@pytest.mark.parametrize("route", ["apply", "operator"])
def test_an_override_for_a_key_the_model_lacks_is_said_once(loaded, tmp_path, route):
    """An override that lands on no field is said once, whichever way it reaches
    a scan: the override's key and the dropped top-level key, never the value.
    Both routes are checked here; the other module,
    tests/unit/config/test_a_respelled_top_level_segment_is_refused.py, keeps a
    control for the apply route on a configuration of its own."""
    apply, operator = _through_both_routes(
        loaded, tmp_path, f"customsection.x={CANARY}"
    )

    config = {"apply": apply, "operator": operator}[route]()

    texts = [w for w in config._resolution_warnings if "'customsection'" in w]
    assert texts == [
        (
            "--config-overrides 'customsection.x': Unknown top-level field "
            "'customsection' - a scan ignores it"
        )
    ]
    assert survivors(config) == survivors_of(DOCUMENT)
    assert_not_echoed(config._resolution_warnings)


@pytest.mark.parametrize("route", ["apply", "operator"])
def test_the_twin_spelling_of_a_field_lands_and_adds_no_text(loaded, tmp_path, route):
    apply, operator = _through_both_routes(
        loaded, tmp_path, "global-settings.severity_threshold=LOW"
    )

    config = {"apply": apply, "operator": operator}[route]()

    assert config.global_settings.severity_threshold == "LOW"
    assert [w for w in config._resolution_warnings if "Unknown top-level" in w] == []


@pytest.mark.parametrize("route", ["apply", "operator"])
def test_a_typo_inside_a_section_is_refused_naming_the_key(loaded, tmp_path, route):
    excinfo = _refused_on(route, loaded, tmp_path, "global_settings.suppresions=[]")

    assert_refusal(excinfo, ASHConfigValidationError, "suppresions")
    assert_not_echoed([str(excinfo.value)])


def test_a_value_that_is_not_an_object_is_refused_by_the_model_naming_the_key(
    loaded,
):
    _, config, _ = loaded

    with pytest.raises(ASHConfigValidationError) as excinfo:
        # Deliberately not JSON: the closing bracket of the list is missing, so the
        # value is read as the text it is, and the model refuses text where a list
        # belongs.
        apply_config_overrides(
            config, ['global_settings.ignore_paths=[{"path":"a/","reason":"r"}']
        )

    assert_refusal(excinfo, ASHConfigValidationError, "ignore_paths")


def test_a_very_long_text_is_applied_as_written(loaded):
    _, config, _ = loaded
    text = oversized_text(1024 * 1024)

    updated = apply_config_overrides(config, [f"project_name={text}"])

    assert updated.project_name == text


def test_a_text_holding_an_undecodable_argument_byte_is_refused_naming_the_key(
    loaded,
):
    """The model refuses a name it cannot encode, so the override is refused
    loudly naming its key, and the configuration is left as it was."""
    _, config, before = loaded
    value = "demo" + chr(0xDCFF)

    with pytest.raises(ASHConfigValidationError) as excinfo:
        apply_config_overrides(config, [f"project_name={value}"])

    assert_refusal(excinfo, ASHConfigValidationError, "project_name")
    assert_not_echoed([str(excinfo.value)], value="demo")
    assert config.model_dump(mode="json", by_alias=True) == before


def test_an_unrelated_override_changes_nothing_it_was_not_asked_to(loaded, capture):
    _, config, _ = loaded

    updated = apply_config_overrides(config, ["global_settings.severity_threshold=LOW"])

    expected = survivors_of(DOCUMENT)
    expected["severity_threshold"] = "LOW"
    assert survivors(updated) == expected
    assert_no_ash_warning(capture)
    assert CANARY not in str(updated._resolution_warnings)
