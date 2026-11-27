"""How a worker's answer lines are read past a bad line.

The child writes a protocol header and then one answer per line. The parent reads
them with the child's death in mind: a line that is cut short, nested too deep,
not JSON or not an answer ends the read, and the answers before it are kept. The
template whose answer was lost fails and a new child takes the rest.
"""

import json
from pathlib import Path
from typing import List

import pytest

from automated_security_helper.utils import cdk_nag_worker
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_escape_of,
    write_bytes,
    write_text,
)

pytestmark = pytest.mark.unit

SUBPROCESS_UTILS = "automated_security_helper.utils.subprocess_utils"
REPLACEMENT = chr(0xFFFD)
HEADER = json.dumps({"protocol": cdk_nag_worker.PROTOCOL_VERSION})


def _answer(number, **changes):
    answer = {"status": "not-cloudformation", "logs": [], "n": number}
    answer.update(changes)
    return answer


A1, A2, A3 = _answer(1), _answer(2), _answer(3)


def _lines(middle: str) -> str:
    return "\n".join([HEADER, json.dumps(A1), middle, json.dumps(A3)]) + "\n"


def _nested_answer(levels: int) -> str:
    """An answer line that is otherwise kept (a status, logs, a number), with
    *levels* arrays inside one another in a member the reader does not know. The
    object around them is one more level, so the line is nested *levels* + 1 deep."""
    return (
        '{"status": "not-cloudformation", "logs": [], "n": 2, "extra": '
        + "[" * levels
        + "]" * levels
        + "}"
    )


def _read(tmp_path, text=None, data=None):
    path = tmp_path / "response.jsonl"
    if data is not None:
        write_bytes(path, data)
    else:
        write_text(path, text)
    return cdk_nag_worker._read_response(path)


def test_the_control_reads_every_answer(tmp_path):
    assert _read(tmp_path, _lines(json.dumps(A2))) == (True, [A1, A2, A3], False)


STOPS_THE_READ = [
    pytest.param("[]", id="wrong-type"),
    pytest.param(json.dumps({"logs": [], "n": 2}), id="missing-field"),
    pytest.param("{}", id="empty-field"),
    # An answer in every way but its depth: one level past the limit.
    pytest.param(_nested_answer(cdk_nag_worker._MAX_ANSWER_NESTING), id="oversized"),
]


@pytest.mark.parametrize("middle", STOPS_THE_READ)
def test_a_bad_middle_line_ends_the_read_and_keeps_the_answers_before_it(
    tmp_path, middle
):
    assert _read(tmp_path, _lines(middle)) == (True, [A1], False)


def test_an_answer_nested_exactly_to_the_limit_is_kept(tmp_path):
    # The same line as the oversized one, one level shallower: it is read.
    middle = _nested_answer(cdk_nag_worker._MAX_ANSWER_NESTING - 1)
    started, answers, cut = _read(tmp_path, _lines(middle))
    assert (started, cut) == (True, False)
    assert [answer["n"] for answer in answers] == [1, 2, 3]


def test_an_unknown_status_is_kept_as_written(tmp_path):
    weird = _answer(2, status="weird")
    assert _read(tmp_path, _lines(json.dumps(weird))) == (True, [A1, weird, A3], False)


def test_another_protocol_number_reads_nothing(tmp_path):
    header = json.dumps({"protocol": cdk_nag_worker.PROTOCOL_VERSION + 1})
    text = "\n".join([header, json.dumps(A1), json.dumps(A2)]) + "\n"
    assert _read(tmp_path, text) == (False, [], False)


def test_a_lone_surrogate_in_a_log_message_is_kept_as_written(tmp_path):
    middle = (
        '{"status": "not-cloudformation", "logs": ["x'
        + json_escape_of(LONE_SURROGATE)
        + '"], "n": 2}'
    )
    started, answers, cut = _read(tmp_path, _lines(middle))
    assert (started, cut) == (True, False)
    assert [answer["n"] for answer in answers] == [1, 2, 3]
    assert answers[1]["logs"] == ["x" + LONE_SURROGATE]


def test_undecodable_bytes_in_a_log_message_are_replaced_as_documented(tmp_path):
    head = ("\n".join([HEADER, json.dumps(A1)]) + "\n").encode("utf-8")
    middle = b'{"status": "not-cloudformation", "logs": ["x' + UNDECODABLE_UTF8
    middle += b'"], "n": 2}\n'
    tail = (json.dumps(A3) + "\n").encode("utf-8")
    started, answers, cut = _read(tmp_path, data=head + middle + tail)
    assert (started, cut) == (True, False)
    assert [answer["n"] for answer in answers] == [1, 2, 3]
    assert answers[1]["logs"] == ["x" + REPLACEMENT * 2]


def test_an_unknown_member_of_an_answer_is_kept(tmp_path):
    extra = _answer(2, extra=1)
    assert _read(tmp_path, _lines(json.dumps(extra))) == (True, [A1, extra, A3], False)


def test_a_file_cut_inside_an_answer_never_counts_the_cut_line(tmp_path):
    text = "\n".join([HEADER, json.dumps(A1), json.dumps(A2), json.dumps(A3)]) + "\n"
    assert _read(tmp_path, cut_inside(text, '"n": 3')) == (True, [A1, A2], False)


def test_a_malformed_middle_answer_fails_one_template_and_a_new_child_takes_the_rest(
    tmp_path, monkeypatch
):
    templates: List[Path] = []
    for index in range(3):
        path = tmp_path / f"t{index}.yaml"
        path.write_text("Resources: {}\n", encoding="utf-8")
        templates.append(path)
    requests: List[dict] = []

    def fake(command, **kwargs):
        request_path, response_path = Path(command[-2]), Path(command[-1])
        request = json.loads(request_path.read_text(encoding="utf-8"))
        requests.append(request)
        if len(requests) == 1:
            lines = [
                HEADER,
                json.dumps(A1),
                "this line is not an answer",
                json.dumps(A3),
            ]
        else:
            lines = [HEADER] + [json.dumps(A2) for _ in request["templates"]]
        write_text(response_path, "\n".join(lines) + "\n")
        return {"returncode": 0}

    monkeypatch.setattr(f"{SUBPROCESS_UTILS}.run_command_with_output_handling", fake)
    outdir = tmp_path / "out"

    def call(template):
        return cdk_nag_worker.run_cdk_nag_against_cfn_template(
            template_path=template,
            nag_packs=["AwsSolutionsChecks"],
            outdir=outdir,
            include_compliant_checks=False,
            honor_template_suppressions=True,
        )

    with cdk_nag_worker.cdk_nag_worker_batch(
        [str(template) for template in templates], outdir, values=()
    ):
        assert call(templates[0]) is None
        # The reason of a child that stopped before answering, not another
        # RuntimeError of the same path (no answer, an unknown status).
        with pytest.raises(RuntimeError, match="before answering"):
            call(templates[1])
        assert call(templates[2]) is None
    # Two children: the first is asked for all three templates, the second only
    # for the one the first never answered.
    assert [request["templates"] for request in requests] == [
        [template.as_posix() for template in templates],
        [templates[2].as_posix()],
    ]
