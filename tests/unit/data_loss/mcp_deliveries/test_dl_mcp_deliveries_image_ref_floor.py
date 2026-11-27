"""An image reference out of spec among three: the bad one is refused by name
and the delivered reference is kept; the grammar floor is pinned as it is,
including the characters it lets through.
"""

import base64

import pytest

from automated_security_helper.cli.mcp import sessions
from automated_security_helper.cli.mcp import source_delivery as sd
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE, oversized_text
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit

SESSION = "dl-image-session"

REFS = [
    "registry.example/team/app:1.0",
    "registry.example/team/app@sha256:" + "a" * 64,
    "localhost:5000/app:dev",
]


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "root"))
    sessions.reset_default_registry_for_tests()
    yield SESSION
    sd._drop_session_image_locator(SESSION)
    sessions.reset_default_registry_for_tests()


def test_the_three_references_are_accepted_in_turn(session):
    for ref in REFS:
        assert sd.validate_image_ref(ref) == ref
        sd.set_source_image(ref, session_id=session)
        assert sd.get_session_image_locator(session).ref == ref


@pytest.mark.parametrize(
    "bad,needle",
    [
        pytest.param("", "image_ref names no reference", id="empty-field"),
        pytest.param("   ", "image_ref names no reference", id="empty-field-blank"),
        pytest.param(
            "-registry.example/app:1",
            "image_ref cannot start with '-'",
            id="bad-path-dash",
        ),
        pytest.param(
            "registry.example/app:1" + chr(0x1B),
            "carries whitespace or a control character",
            id="control-escape",
        ),
        pytest.param(
            "registry.example/app:1" + chr(0x7F),
            "carries whitespace or a control character",
            id="control-delete",
        ),
        pytest.param(
            "registry.example/ap\tp:1",
            "carries whitespace or a control character",
            id="control-tab",
        ),
    ],
)
def test_a_reference_that_can_never_be_one_is_refused_and_the_previous_is_kept(
    session, bad, needle
):
    sd.set_source_image(REFS[0], session_id=session)
    with pytest.raises(ValueError) as excinfo:
        sd.set_source_image(bad, session_id=session)
    assert_refusal(excinfo, ValueError, needle)
    assert sd.get_session_image_locator(session).ref == REFS[0]


def test_an_image_archive_with_the_wrong_checksum_keeps_the_previous_reference(session):
    sd.set_source_image(REFS[0], session_id=session)
    payload = b"not a tar archive"
    sd.set_source_image_archive_chunk(
        upload_id="img-up",
        sequence=0,
        data_b64=base64.b64encode(payload).decode("ascii"),
        last=True,
        session_id=session,
    )
    with pytest.raises(ValueError) as excinfo:
        sd.set_source_image_archive_finalize(
            upload_id="img-up", expected_sha256="0" * 64, session_id=session
        )
    assert_refusal(excinfo, ValueError, "sha256 mismatch")
    assert sd.get_session_image_locator(session).ref == REFS[0]


def test_a_reference_past_the_length_cap_is_refused(session):
    too_long = oversized_text(sd._MAX_IMAGE_REF_CHARS)
    with pytest.raises(ValueError) as excinfo:
        sd.validate_image_ref(too_long)
    assert_refusal(
        excinfo,
        ValueError,
        "image_ref is too long",
        f"{sd._MAX_IMAGE_REF_CHARS + 1} characters",
    )


@pytest.mark.parametrize(
    "suffix",
    [
        pytest.param(chr(0x9B), id="measured-gap-c1-control"),
        pytest.param(LONE_SURROGATE, id="measured-gap-lone-surrogate"),
    ],
)
def test_characters_the_floor_does_not_refuse_are_kept_exactly_as_given(suffix):
    ref = REFS[0] + suffix
    assert sd.validate_image_ref(ref) == ref
