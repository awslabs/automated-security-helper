"""One resource the template model rejects refuses the whole template.

This pins today's behavior: the template is refused as a whole, loudly, naming
the file and the error type and never the rejected value, and the other
templates of the tree are still selected. A change to that rule would show here.
"""

import pytest

from automated_security_helper.utils.cfn_template_discovery import discover_templates
from automated_security_helper.utils.cfn_template_model import (
    CloudFormationTemplateModelError,
    get_model_from_template_text,
)
from tests.unit.data_loss.cfn_templates.dl_cfn_fixtures import (
    discovery_tree,
    template_document,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_escape_of,
    json_text,
    with_value_at,
    without_member,
    yaml_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
)

pytestmark = pytest.mark.unit

MODELED = "carries a Resources mapping but could not be modeled as CloudFormation"
MIDDLE = "/Resources/MiddleTopic"
#: A resource type the model refuses for its "!", with the canary inside it.
BAD_TYPE = "AWS::SNS::" + CANARY + "!"


def _json_with_surrogate_type() -> str:
    text = json_text(template_document())
    bad_type = '"AWS::SNS::' + CANARY + json_escape_of(LONE_SURROGATE) + '"'
    return text.replace('"AWS::SNS::Topic"', bad_type)


# Every bad value that exists is built around the canary, so a message that
# printed the value would fail assert_not_echoed. Two cases have no value to
# print: "missing-field" leaves the Type member out, and "empty-field" writes it
# as the empty string; for those the check can only confirm that the refusal
# still names the file and the error type.
REFUSED = {
    "wrong-type": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), MIDDLE, [CANARY])),
    ),
    "wrong-type-type": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), MIDDLE + "/Type", [CANARY])),
    ),
    "missing-field": (
        "stack.yaml",
        yaml_text(without_member(template_document(), MIDDLE + "/Type")),
    ),
    "empty-field": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), MIDDLE + "/Type", "")),
    ),
    "bad-enum": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), MIDDLE + "/Type", BAD_TYPE)),
    ),
    "lone-surrogate": ("stack.json", _json_with_surrogate_type()),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_rejected_resource_refuses_the_template_by_file_and_error_type(
    tmp_path, capture, case
):
    name, text = REFUSED[case]

    with pytest.raises(CloudFormationTemplateModelError) as excinfo:
        get_model_from_template_text(text, tmp_path / "src" / name)

    assert_refusal(excinfo, CloudFormationTemplateModelError, name, "ValidationError")
    assert_ash_warning_naming(capture, name, MODELED, "ValidationError")
    assert_not_echoed(ash_messages(capture))


def test_a_resource_that_is_a_list_is_a_failed_target_and_the_siblings_are_selected(
    tmp_path, monkeypatch, capture
):
    bad = yaml_text(with_value_at(template_document(), MIDDLE, [CANARY]))
    context = discovery_tree(
        tmp_path,
        monkeypatch,
        {
            "stack.yaml": bad,
            "good-one.yaml": yaml_text(template_document()),
            "good-two.json": json_text(template_document()),
        },
    )
    source = tmp_path / "src"

    found = discover_templates(context, "source", [])

    assert found.templates == [source / "good-one.yaml", source / "good-two.json"]
    assert found.unmodelable == [
        (
            source / "stack.yaml",
            (
                "the template carries a Resources mapping but could not be "
                "modeled as CloudFormation: ValidationError"
            ),
        )
    ]
    assert found.unparseable == []
    assert found.unreadable == []
    assert found.skipped == []
    assert found.refused == []
    assert_ash_warning_naming(capture, "stack.yaml", MODELED, "ValidationError")
    assert_not_echoed(ash_messages(capture))


def test_an_undecodable_template_is_a_failed_target_and_the_siblings_are_selected(
    tmp_path, monkeypatch
):
    text = yaml_text(template_document())
    at = text.index("AWS::SNS::Topic") + len("AWS::")
    data = text[:at].encode() + UNDECODABLE_UTF8 + text[at:].encode()
    context = discovery_tree(
        tmp_path,
        monkeypatch,
        {
            "stack.yaml": data,
            "good-one.yaml": yaml_text(template_document()),
            "good-two.json": json_text(template_document()),
        },
    )
    source = tmp_path / "src"

    found = discover_templates(context, "source", [])

    assert found.templates == [source / "good-one.yaml", source / "good-two.json"]
    (entry,) = found.unreadable
    assert entry[0].endswith("stack.yaml")
    assert entry[1] == "the file could not be read: UnicodeDecodeError"
    assert found.unmodelable == []
    assert found.unparseable == []
    assert found.skipped == []
    assert found.refused == []


def test_a_truncated_template_is_named_as_unparseable_and_the_siblings_are_selected(
    tmp_path, monkeypatch
):
    text = cut_inside(yaml_text(template_document()), "GoodQueue")
    context = discovery_tree(
        tmp_path,
        monkeypatch,
        {
            "stack.yaml": text,
            "good-one.yaml": yaml_text(template_document()),
            "good-two.json": json_text(template_document()),
        },
    )
    source = tmp_path / "src"

    found = discover_templates(context, "source", [])

    assert found.templates == [source / "good-one.yaml", source / "good-two.json"]
    (entry,) = found.unparseable
    assert entry[0].endswith("stack.yaml")
    assert entry[1].startswith(
        "it could be a CloudFormation template but could not be parsed"
    )
    assert found.unmodelable == []
    assert found.unreadable == []
    assert found.skipped == []
    assert found.refused == []


def test_a_key_the_model_does_not_know_is_kept_on_the_resource(tmp_path, capture):
    document = with_value_at(
        template_document(), MIDDLE, {"Type": "AWS::SNS::Topic", "Flavor": "x"}
    )

    model = get_model_from_template_text(
        yaml_text(document), tmp_path / "src" / "stack.yaml"
    )

    assert list(model.Resources) == ["GoodBucket", "MiddleTopic", "GoodQueue"]
    assert model.Resources["MiddleTopic"].model_extra == {"Flavor": "x"}
    assert_no_ash_warning(capture)


def test_the_unmutated_template_models_all_three_resources(tmp_path, capture):
    model = get_model_from_template_text(
        yaml_text(template_document()), tmp_path / "src" / "stack.yaml"
    )

    assert list(model.Resources) == ["GoodBucket", "MiddleTopic", "GoodQueue"]
    assert_no_ash_warning(capture)
