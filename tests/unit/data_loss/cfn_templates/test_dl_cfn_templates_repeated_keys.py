"""A key a CloudFormation template writes twice.

The template model keeps the last writing, as json.loads and the YAML loader do.
CloudFormation documents a repeated key as undefined behavior, so the template
stays evaluated and the repeat is named. No value is echoed; a key name is shown
escaped, on one line.
"""

import pytest

from automated_security_helper.utils import cfn_template_model
from automated_security_helper.utils.cfn_template_discovery import discover_templates
from automated_security_helper.utils.cfn_template_model import (
    TemplateDocumentError,
    get_model_from_template_text,
)
from tests.unit.data_loss.cfn_templates.dl_cfn_fixtures import (
    discovery_tree,
    lines_of,
    template_document,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    json_text,
    json_text_with_repeated_member,
    with_value_at,
    yaml_text,
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

SECOND = {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": CANARY}}

#: A key with a newline, an escape character and a lone surrogate in it.
UNPRINTABLE_KEY = "Q" + chr(10) + "N" + chr(27) + "E" + LONE_SURROGATE
#: How a warning shows it. describe() writes the key as Python's repr does, with
#: a backslash before each of n, x1b and ud800, and the one-line display then
#: doubles the backslash that reads as the start of an x or u escape; the one
#: before n stays single.
SHOWN_KEY = "Q" + chr(92) + "nN" + chr(92) * 2 + "x1bE" + chr(92) * 2 + "ud800"


def _types(model):
    return {name: resource.Type for name, resource in model.Resources.items()}


def _assert_middle_topic_repeated(model):
    """GoodBucket and GoodQueue are unchanged; MiddleTopic holds its last
    writing, in its first position."""
    assert list(model.Resources) == ["GoodBucket", "MiddleTopic", "GoodQueue"]
    assert _types(model) == {
        "GoodBucket": "AWS::S3::Bucket",
        "MiddleTopic": "AWS::SQS::Queue",
        "GoodQueue": "AWS::SQS::Queue",
    }


def test_a_json_resource_written_twice_is_named(tmp_path, capture):
    text = json_text_with_repeated_member(
        template_document(), "/Resources/MiddleTopic", SECOND
    )
    path = tmp_path / "src" / "stack.json"

    model = get_model_from_template_text(text, path)

    _assert_middle_topic_repeated(model)
    assert_ash_warning_naming(
        capture,
        "stack.json",
        "writes a key more than once",
        "key 'MiddleTopic' appears more than once in the object at /Resources",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_yaml_resource_written_twice_is_named_with_both_lines(tmp_path, capture):
    text = yaml_text_with_repeated_key(
        template_document(), "/Resources/MiddleTopic", SECOND
    )
    first, second = lines_of(text, "  MiddleTopic:")
    path = tmp_path / "src" / "stack.yaml"

    model = get_model_from_template_text(text, path)

    _assert_middle_topic_repeated(model)
    assert_ash_warning_naming(
        capture,
        "stack.yaml",
        "writes a key more than once",
        "key 'MiddleTopic' appears more than once in the mapping at /Resources "
        f"(lines {first} and {second})",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_json_resources_block_written_twice_is_named(tmp_path, capture):
    block = {"GoodQueue": {"Type": "AWS::SQS::Queue"}}
    text = json_text_with_repeated_member(template_document(), "/Resources", block)

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.json")

    assert _types(model) == {"GoodQueue": "AWS::SQS::Queue"}
    assert_ash_warning_naming(
        capture,
        "stack.json",
        "key 'Resources' appears more than once at the top level",
    )


def test_a_yaml_resources_block_written_twice_is_named(tmp_path, capture):
    block = {"GoodQueue": {"Type": "AWS::SQS::Queue"}}
    text = yaml_text_with_repeated_key(template_document(), "/Resources", block)
    first, second = lines_of(text, "Resources:")

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.yaml")

    assert _types(model) == {"GoodQueue": "AWS::SQS::Queue"}
    assert_ash_warning_naming(
        capture,
        "stack.yaml",
        "key 'Resources' appears more than once at the top level "
        f"(lines {first} and {second})",
    )


def test_a_yaml_property_written_twice_is_named_without_its_value(tmp_path, capture):
    document = with_value_at(
        template_document(),
        "/Resources/GoodQueue",
        {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": "queue-one"}},
    )
    text = yaml_text_with_repeated_key(
        document, "/Resources/GoodQueue/Properties/QueueName", CANARY
    )
    first, second = lines_of(text, "      QueueName:")

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.yaml")

    assert list(model.Resources) == ["GoodBucket", "MiddleTopic", "GoodQueue"]
    properties = model.Resources["GoodQueue"].model_extra["Properties"]
    assert properties["QueueName"] == CANARY
    assert_ash_warning_naming(
        capture,
        "key 'QueueName' appears more than once in the mapping at "
        f"/Resources/GoodQueue/Properties (lines {first} and {second})",
    )
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_key_with_a_newline_a_control_and_a_surrogate_is_shown_on_one_line(
    tmp_path, capture
):
    document = with_value_at(
        template_document(),
        "/Resources/GoodQueue",
        {"Type": "AWS::SQS::Queue", "Properties": {UNPRINTABLE_KEY: "queue-one"}},
    )
    text = json_text_with_repeated_member(
        document, "/Resources/GoodQueue/Properties/" + UNPRINTABLE_KEY, CANARY
    )

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.json")

    kept = model.Resources["GoodQueue"].model_extra["Properties"]
    assert kept[UNPRINTABLE_KEY] == CANARY
    record = assert_ash_warning_naming(
        capture,
        "stack.json",
        "writes a key more than once",
        f"key '{SHOWN_KEY}' appears more than once in the object at "
        "/Resources/GoodQueue/Properties",
    )
    message = record.getMessage()
    assert len(message.splitlines()) == 1
    assert message.isascii()
    assert message.isprintable()
    for raw in (chr(10), chr(27), LONE_SURROGATE):
        assert raw not in message
    assert_not_echoed(ash_messages(capture))


def test_a_plain_and_a_quoted_key_that_read_as_one_text_are_named(tmp_path, capture):
    text = (
        "Resources:\n"
        "  2024:\n"
        "    Type: AWS::S3::Bucket\n"
        "  MiddleTopic:\n"
        "    Type: AWS::SNS::Topic\n"
        "  '2024':\n"
        "    Type: AWS::SQS::Queue\n"
    )

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.yaml")

    assert list(model.Resources) == ["2024", "MiddleTopic"]
    assert _types(model)["2024"] == "AWS::SQS::Queue"
    assert_ash_warning_naming(
        capture,
        "key '2024' appears more than once in the mapping at /Resources (lines 2 and 6)",
    )


def test_a_template_with_a_repeated_key_still_reaches_every_scanner(
    tmp_path, monkeypatch, capture
):
    repeated = yaml_text_with_repeated_key(
        template_document(), "/Resources/MiddleTopic", SECOND
    )
    context = discovery_tree(
        tmp_path,
        monkeypatch,
        {
            "stack.yaml": repeated,
            "good-one.yaml": yaml_text(template_document()),
            "good-two.json": json_text(template_document()),
        },
    )
    source = tmp_path / "src"

    found = discover_templates(context, "source", [])

    assert found.templates == [
        source / "good-one.yaml",
        source / "good-two.json",
        source / "stack.yaml",
    ]
    assert found.unmodelable == []
    assert found.unparseable == []
    assert found.unreadable == []
    assert found.skipped == []
    assert found.refused == []
    assert_ash_warning_naming(capture, "stack.yaml", "writes a key more than once")


@pytest.mark.parametrize(
    "case",
    ["json", "yaml", "merge-override", "case-variant-ids", "not-a-template"],
)
def test_nothing_is_named_when_no_key_repeats(tmp_path, capture, case):
    if case == "json":
        text = json_text(template_document())
        expected = 3
    elif case == "yaml":
        text = yaml_text(template_document())
        expected = 3
    elif case == "merge-override":
        text = (
            "Resources:\n"
            "  GoodBucket: &base\n"
            "    Type: AWS::S3::Bucket\n"
            "  MiddleTopic:\n"
            "    <<: *base\n"
            "    Type: AWS::SNS::Topic\n"
        )
        expected = 2
    elif case == "case-variant-ids":
        text = (
            "Resources:\n"
            "  On:\n"
            "    Type: AWS::S3::Bucket\n"
            "  on:\n"
            "    Type: AWS::SNS::Topic\n"
        )
        expected = 2
    else:
        text = "service: a\nservice: b\n"
        expected = None

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.yaml")

    if expected is None:
        assert model is None
    else:
        assert len(model.Resources) == expected
    if case == "merge-override":
        assert _types(model)["MiddleTopic"] == "AWS::SNS::Topic"
    if case == "case-variant-ids":
        assert sorted(model.Resources) == ["On", "on"]
    assert_no_ash_warning(capture)


def test_the_json_nesting_bound_still_refuses_before_any_report(tmp_path, capture):
    depth = cfn_template_model.JSON_NESTING_LIMIT
    deep = "[" * depth + "]" * depth
    text = (
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {'
        '"GoodBucket": {"Type": "AWS::S3::Bucket"}, '
        '"MiddleTopic": {"Type": "AWS::SNS::Topic"}, '
        '"MiddleTopic": {"Type": "AWS::SNS::Topic", "Properties": {"Deep": '
        + deep
        + "}}, "
        '"GoodQueue": {"Type": "AWS::SQS::Queue"}}}'
    )
    with pytest.raises(TemplateDocumentError):
        get_model_from_template_text(text, tmp_path / "src" / "stack.json")

    assert_no_ash_warning(capture)
