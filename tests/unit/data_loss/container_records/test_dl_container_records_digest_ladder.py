"""Engine replies and crane output fed to the digest ladder as data (pins)."""

from __future__ import annotations

import json

import pytest

from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.utils import image_digest_resolver as resolver
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    cut_inside,
    json_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming

pytestmark = pytest.mark.unit

REF = "registry.example.test/team/app:1"
OWN = "registry.example.test/team/app"
D1 = "sha256:" + "b" * 64
D2 = "sha256:" + "a" * 64
REQUEST_FOR_REF = "/images/registry.example.test/team/app:1/json"


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, amount: int = -1) -> bytes:
        return self._body if amount < 0 else self._body[:amount]


def _engine(monkeypatch, tmp_path, body, status: int = 200, ref: str = REF):
    """Feed *body* as the engine's reply; no socket is opened.

    Returns the function that asks for *ref*, and the list of request paths the
    engine was sent, which the function fills as it runs.
    """
    paths = []

    class Fake:
        def __init__(self, path, timeout):
            self.path = path

        def request(self, method, url):
            paths.append(url)

        def getresponse(self):
            return _Response(status, body)

        def close(self):
            pass

    monkeypatch.setattr(resolver, "_UnixHTTPConnection", Fake)
    sock = str(tmp_path / "engine.sock")
    return (lambda: resolver.inspect_digest(ref, sock)), paths


def _record(**fields):
    return json.dumps(fields).encode()


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b"[]", (None, "the engine's answer was not an image record")),
        (_record(RepoDigests=[]), (None, "the engine's record names no digest")),
        (
            _record(RepoDigests=[""], Id=""),
            (None, "the engine's record names no digest"),
        ),
        (_record(RepoDigests=[f"{OWN}@{D1}", f"{OWN}@{D2}"]), (D1, "")),
        (_record(RepoDigests=[f"{OWN}@{D1}"], Id=D2, Labels={"k": "v"}), (D1, "")),
        (_record(RepoDigests=[f"{OWN}@sha256:" + "B" * 64], Id=D2), (D2, "")),
    ],
    ids=[
        "list-reply",
        "no-id",
        "empty-fields",
        "repeated-entries-first-wins",
        "unknown-field",
        "own-entry-malformed-uses-id",
    ],
)
def test_the_engine_reply_gives_the_pinned_answer(
    monkeypatch, tmp_path, body, expected
):
    ask, _paths = _engine(monkeypatch, tmp_path, body)

    answer = ask()

    assert answer == expected


def test_a_lone_surrogate_entry_is_skipped_and_the_id_is_used(monkeypatch, tmp_path):
    document = {"RepoDigests": [f"{OWN}@{D1}"], "Id": D2}
    text = json_text(document).replace(
        D1, D1 + LONE_SURROGATE.encode("unicode_escape").decode()
    )
    ask, _paths = _engine(monkeypatch, tmp_path, text.encode())

    answer = ask()

    # As an ASCII render: an answer that kept the entry would hold the lone
    # surrogate, which a failure report cannot carry.
    assert ascii(answer) == ascii((D2, ""))


@pytest.mark.parametrize(
    "body",
    [bytes([0xFF, 0xFE, 0x7B]), cut_inside(json_text({"Id": D2}), '"Id"').encode()],
    ids=["undecodable", "truncated"],
)
def test_an_unreadable_reply_says_the_engine_could_not_be_asked(
    monkeypatch, tmp_path, body
):
    ask, _paths = _engine(monkeypatch, tmp_path, body)

    digest, why = ask()

    assert digest is None
    assert why.startswith("the engine could not be asked")


def test_an_oversized_reply_is_refused(monkeypatch, tmp_path):
    body = b" " * (resolver._MAX_INSPECT_BYTES + 1)
    ask, _paths = _engine(monkeypatch, tmp_path, body)

    answer = ask()

    assert answer == (None, "the engine's answer was too large")


def test_a_repository_digest_of_the_wrong_type_falls_back_whole(
    monkeypatch, tmp_path, capture
):
    ask, paths = _engine(monkeypatch, tmp_path, _record(RepoDigests=5, Id=D2))
    image = ImageLocator(ref=REF)
    asked = []

    def inspector(ref):
        asked.append(ref)
        return ask()

    result = resolver.resolve_image_locator(
        image, offline=True, inspector=("docker", inspector)
    )

    assert result is image
    assert asked == [REF]
    assert paths == [REQUEST_FOR_REF]
    assert_ash_warning_naming(capture, REF, "could not be asked (TypeError)")


def test_the_type_error_comes_from_reading_the_repository_digests(
    monkeypatch, tmp_path
):
    ask, paths = _engine(monkeypatch, tmp_path, _record(RepoDigests=5, Id=D2))

    with pytest.raises(TypeError, match="not iterable"):
        ask()

    assert paths == [REQUEST_FOR_REF]


def test_the_request_path_for_a_reference_is_the_reference(monkeypatch, tmp_path):
    ask, paths = _engine(monkeypatch, tmp_path, _record(Id=D2))

    answer = ask()

    assert answer == (D2, "")
    assert paths == [REQUEST_FOR_REF]


@pytest.mark.parametrize(
    ("ref", "request_path"),
    [
        (
            "registry.example.test/team/app:1?x=1",
            "/images/registry.example.test/team/app:1%3Fx%3D1/json",
        ),
        (
            "registry.example.test/team/app:1#frag",
            "/images/registry.example.test/team/app:1%23frag/json",
        ),
    ],
    ids=["question-mark", "number-sign"],
)
def test_a_reference_holding_a_query_or_fragment_mark_is_encoded_in_the_request(
    monkeypatch, tmp_path, ref, request_path
):
    ask, paths = _engine(monkeypatch, tmp_path, _record(Id=D2), ref=ref)

    answer = ask()

    assert answer == (D2, "")
    assert paths == [request_path]


def test_an_option_shaped_reference_is_refused_before_any_rung(capture):
    image = ImageLocator(ref="-x")
    calls = []

    result = resolver.resolve_image_locator(
        image,
        offline=False,
        inspector=("docker", lambda ref: calls.append(ref)),
        crane="/nonexistent/crane",
        runner=lambda argv, timeout: calls.append(argv),
    )

    assert result is image
    assert calls == []
    assert_ash_warning_naming(capture, "starts with '-'")


def test_crane_gets_the_reference_after_two_dashes(tmp_path):
    seen = []
    crane = str(tmp_path / "crane")

    def runner(argv, timeout):
        seen.append(argv)
        return 0, D1 + "\n"

    result = resolver.resolve_image_locator(
        ImageLocator(ref=REF),
        offline=False,
        runner=runner,
        crane=crane,
        detect_engine=False,
    )

    assert seen == [[crane, "digest", "--", REF]]
    assert result.resolved_digest == D1


@pytest.mark.parametrize(
    ("answer", "needle"),
    [((0, "garbage\n"), "printed no sha256 digest"), ((1, ""), "exited 1")],
    ids=["garbage", "exit-1"],
)
def test_a_crane_answer_that_names_no_digest_falls_back_and_says_why(
    tmp_path, capture, answer, needle
):
    image = ImageLocator(ref=REF)

    result = resolver.resolve_image_locator(
        image,
        offline=False,
        runner=lambda argv, timeout: answer,
        crane=str(tmp_path / "crane"),
        detect_engine=False,
    )

    assert result is image
    assert_ash_warning_naming(capture, needle)
