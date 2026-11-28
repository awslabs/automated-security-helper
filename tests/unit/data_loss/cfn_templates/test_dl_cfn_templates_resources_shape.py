"""A template whose Resources section is missing, misspelled or not a mapping.

Such a file reaches no CloudFormation scanner. It is still not a failed target
(which files are templates is unchanged), but the file is named so the gap is
visible. Files that merely look similar (a Serverless Framework file, an Azure
template, a Helm values file) are never named.
"""

import pytest
import yaml

from automated_security_helper.utils.cfn_template_discovery import discover_templates
from automated_security_helper.utils.cfn_template_model import (
    get_model_from_template_text,
)
from tests.unit.data_loss.cfn_templates.dl_cfn_fixtures import (
    RESOURCES,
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
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

NOT_A_MAPPING = "its top-level Resources is not a mapping"
NO_RESOURCES_KEY = "declares AWSTemplateFormatVersion"
NO_RULE = "no rule will be evaluated against it"


def _renamed(old: str, new: str) -> dict:
    document = template_document()
    return {(new if key == old else key): value for key, value in document.items()}


def _lone_surrogate_key_text() -> str:
    return (
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources'
        + json_escape_of(LONE_SURROGATE)
        + '": {"GoodBucket": {"Type": "AWS::S3::Bucket"}}}'
    )


NAMED_CASES = {
    "wrong-type": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), "/Resources", [CANARY])),
        (NO_RULE, NOT_A_MAPPING),
    ),
    "wrong-type-string": (
        "stack.json",
        json_text(with_value_at(template_document(), "/Resources", CANARY)),
        (NO_RULE, NOT_A_MAPPING),
    ),
    "wrong-type-number": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), "/Resources", 5)),
        (NO_RULE, NOT_A_MAPPING),
    ),
    "missing-field": (
        "stack.yaml",
        yaml_text(without_member(template_document(), "/Resources")),
        (NO_RESOURCES_KEY, "has no top-level Resources key"),
    ),
    "empty-field": (
        "stack.yaml",
        yaml_text(with_value_at(template_document(), "/Resources", None)),
        (NOT_A_MAPPING,),
    ),
    "bad-enum": (
        "stack.yaml",
        yaml_text(_renamed("Resources", "resources")),
        (
            NO_RESOURCES_KEY,
            "has no top-level Resources key",
            "its top-level key 'resources' differs from Resources only in case",
        ),
    ),
    "bad-enum-upper": (
        "stack.json",
        json_text(_renamed("Resources", "RESOURCES")),
        ("its top-level key 'RESOURCES' differs from Resources only in case",),
    ),
    "lone-surrogate": (
        "stack.json",
        _lone_surrogate_key_text(),
        (NO_RESOURCES_KEY, "has no top-level Resources key"),
    ),
    "timestamp": (
        "stack.yaml",
        (
            "AWSTemplateFormatVersion: 2010-09-09\nresources:\n  GoodBucket:\n"
            "    Type: AWS::S3::Bucket\n"
        ),
        (NO_RESOURCES_KEY,),
    ),
}


@pytest.mark.parametrize("case", sorted(NAMED_CASES))
def test_a_template_with_no_resources_mapping_is_named(tmp_path, capture, case):
    name, text, needles = NAMED_CASES[case]

    model = get_model_from_template_text(text, tmp_path / "src" / name)

    assert model is None
    assert_ash_warning_naming(capture, name, *needles)
    assert_not_echoed(ash_messages(capture))


def test_a_resources_block_written_twice_with_a_list_last_is_named_twice(
    tmp_path, capture
):
    text = yaml_text_with_repeated_key(template_document(), "/Resources", [CANARY])

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.yaml")

    assert model is None
    repeated = assert_ash_warning_naming(
        capture, "key 'Resources' appears more than once at the top level"
    )
    not_a_mapping = assert_ash_warning_naming(capture, "stack.yaml", NOT_A_MAPPING)
    assert repeated is not not_a_mapping
    assert_not_echoed(ash_messages(capture))


def test_an_empty_resources_mapping_is_admitted_without_a_report(tmp_path, capture):
    text = yaml_text(with_value_at(template_document(), "/Resources", {}))

    model = get_model_from_template_text(text, tmp_path / "src" / "stack.yaml")

    assert model is not None
    assert model.Resources == {}
    assert_no_ash_warning(capture)


SERVERLESS = (
    "service: shop\nprovider:\n  name: aws\nresources:\n  Resources:\n    B:\n"
    "      Type: AWS::S3::Bucket\n"
)
AZURE = (
    '{"$schema": "https://schema.test.invalid/deploymentTemplate.json", '
    '"contentVersion": "1.0.0.0", "resources": '
    '[{"type": "Microsoft.Storage/storageAccounts"}]}'
)
HELM_VALUES = 'resources:\n  limits:\n    cpu: "1"\n'
PLAIN_DESCRIPTION = "Description: no resources here\n"


@pytest.mark.parametrize(
    "text",
    [SERVERLESS, AZURE, HELM_VALUES, PLAIN_DESCRIPTION],
    ids=["serverless", "azure", "helm-values", "description-only"],
)
def test_a_file_that_is_not_a_template_is_not_named(tmp_path, capture, text):
    model = get_model_from_template_text(text, tmp_path / "src" / "other.yaml")

    assert model is None
    assert_no_ash_warning(capture)


def test_a_template_without_resources_is_named_and_its_siblings_stay_templates(
    tmp_path, monkeypatch, capture
):
    bad = yaml_text(with_value_at(template_document(), "/Resources", [CANARY]))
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
    assert found.unmodelable == []
    assert found.unparseable == []
    assert found.unreadable == []
    assert found.skipped == []
    assert found.refused == []
    assert_ash_warning_naming(capture, "stack.yaml", NOT_A_MAPPING)
    for text in (yaml_text(template_document()), json_text(template_document())):
        model = get_model_from_template_text(text, source / "x")
        assert list(model.Resources) == list(RESOURCES)


def test_an_undecodable_file_without_resources_keeps_its_skip_and_its_siblings(
    tmp_path, monkeypatch
):
    text = yaml_text(_renamed("Resources", "resources"))
    marker = "AWS::S3::Bucket"
    at = text.index(marker) + len("AWS::")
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
    (entry,) = found.skipped
    assert entry[0].endswith("stack.yaml")
    assert entry[1].startswith("not UTF-8")
    assert "UnicodeDecodeError" in entry[1]


def test_a_truncated_file_without_resources_stays_named_as_unparseable(
    tmp_path, monkeypatch
):
    text = cut_inside(yaml_text(_renamed("Resources", "resources")), "GoodQueue")
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(text)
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
