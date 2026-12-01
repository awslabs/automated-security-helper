# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bounds and records of the cdk-nag worker that the first cut left open.

Each test was red at the base it was written against:

- ``scan_timeout`` bounds the batch, so a child started after one died gets what is left
  of the limit, and nothing is started once the limit is spent;
- a child the runner could neither wait for nor stop fails every pending template and no
  new child is started beside it; a child that ended with no exit status is not said to
  have "exited None";
- an OSError raised in the child comes back as an OSError with its errno, strerror and
  file names, not as a plain Exception carrying the repr-quoted text; the native
  Windows code reaches the constructor only when the child's error had one;
- every path in the request file is absolute;
- the response is read in bounded pieces, never with one cap-sized allocation;
- the level the child collects at follows what ASH's last resort would show in-process;
- the batchless seam puts its scratch files in a temporary directory, not the cwd;
- batch membership is a set lookup.
"""

import json
import logging
import os
import tempfile
import types
from pathlib import Path

import pytest

from automated_security_helper.utils import cdk_nag_worker
from automated_security_helper.utils import log as ash_log
from automated_security_helper.utils.subprocess_utils import COULD_NOT_STOP_REASON

pytestmark = pytest.mark.unit

SUBPROCESS_UTILS = "automated_security_helper.utils.subprocess_utils"
NOT_CFN = {"status": "not-cloudformation", "logs": []}


def _header_only_runner(outcome):
    """A runner whose child wrote the protocol header and nothing more. For another
    command line it writes nothing."""

    def fake(command, **kwargs):
        if cdk_nag_worker._CHILD_BOOTSTRAP in command:
            response_path = Path(command[-1])
            response_path.write_text(
                json.dumps({"protocol": cdk_nag_worker.PROTOCOL_VERSION}) + "\n",
                encoding="utf-8",
            )
        return dict(outcome)

    return fake


def test_the_header_only_runner_creates_nothing_for_another_command_line(
    tmp_path, monkeypatch
):
    """Only the cdk-nag child's own command line gets the protocol header written at
    the path it ends with. Another command line, run from the working directory,
    creates nothing."""
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    other = ["python", "-c", "pass", "request.json", "response.jsonl"]

    _header_only_runner({"returncode": 0})(other)

    assert sorted(path.name for path in cwd.iterdir()) == []


# ---------------------------------------------------------------------------
# The batch's time limit
# ---------------------------------------------------------------------------


def test_a_retry_child_gets_what_is_left_of_the_scan_timeout(tmp_path, monkeypatch):
    """At the base every child was started with the full timeout."""
    clock = {"now": 1000.0}
    monkeypatch.setattr(cdk_nag_worker.time, "monotonic", lambda: clock["now"])
    seen = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen.append((list(pending), timeout, declared_timeout))
        clock["now"] += 100.0
        if len(seen) == 1:
            return (
                [NOT_CFN],
                "the cdk-nag worker process exited 1 before answering: x",
                False,
                {"returncode": 1},
            )
        return [NOT_CFN for _ in pending], None, False, {"returncode": 0}

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=300.0, values=()
    )

    batch._evaluate(list(batch.templates), {"nag_packs": ["AwsSolutionsChecks"]})

    assert seen[0][1] == 300.0
    assert seen[0][2] == 300.0
    assert seen[1][0] == ["c.yaml"]
    assert seen[1][1] == pytest.approx(200.0)
    assert seen[1][2] == 300.0
    assert "b.yaml" in batch.errors
    assert "c.yaml" in batch.answers


def test_no_child_is_started_once_the_scan_timeout_is_spent(tmp_path, monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(cdk_nag_worker.time, "monotonic", lambda: clock["now"])
    seen = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen.append(list(pending))
        clock["now"] += 400.0
        return (
            [NOT_CFN],
            "the cdk-nag worker process exited 1 before answering: x",
            False,
            {"returncode": 1},
        )

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=300.0, values=()
    )

    batch._evaluate(list(batch.templates), {})

    assert len(seen) == 1
    assert "time ran out" in batch.errors["c.yaml"]
    assert "scan_timeout" in batch.errors["c.yaml"]


def test_no_child_is_started_with_less_than_it_needs_to_start(tmp_path, monkeypatch):
    """With 0.3 s of the limit left a child was still started; it cannot get past jsii
    startup, is certain to time out, and the pending templates then read "timed out
    after 300 s ... was killed" beside an extra timed-out record. Below the minimum the
    "time ran out" reason, which describes this case, is given without a child."""
    clock = {"now": 1000.0}
    monkeypatch.setattr(cdk_nag_worker.time, "monotonic", lambda: clock["now"])
    seen = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen.append(list(pending))
        clock["now"] += 300.0 - 0.3
        return (
            [NOT_CFN],
            "the cdk-nag worker process exited 1 before answering: x",
            False,
            {"returncode": 1},
        )

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=300.0, values=()
    )

    batch._evaluate(list(batch.templates), {})

    assert len(seen) == 1
    assert "time ran out" in batch.errors["c.yaml"]
    assert "was killed" not in batch.errors["c.yaml"]
    assert batch.failed_child_responses == [{"returncode": 1}]


def test_a_child_that_started_and_died_is_not_followed_by_one_under_the_full_floor(
    tmp_path, monkeypatch
):
    """Under a limit of 8 seconds a child wrote its header, died on the first template
    after 3.5 seconds, and 4.5 seconds were left. A child started with that much is
    below the five seconds it needs to get past jsii startup, so it would time out and
    add a timed-out record for templates that were never going to be evaluated. The
    floor was loosened to half the limit for every retry, 4 seconds here, which started
    that child. Only the retry after a child that wrote no header gets the looser floor
    (the next test)."""
    clock = {"now": 1000.0}
    monkeypatch.setattr(cdk_nag_worker.time, "monotonic", lambda: clock["now"])
    seen = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen.append((list(pending), timeout))
        clock["now"] += 3.5
        return (
            [],
            "the cdk-nag worker process exited 139 before answering: x",
            False,
            {"returncode": 139, "worker_started": True},
        )

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=8.0, values=()
    )

    batch._evaluate(list(batch.templates), {})

    assert [pending for pending, _ in seen] == [["a.yaml", "b.yaml", "c.yaml"]]
    assert "exited 139" in batch.errors["a.yaml"]
    assert "time ran out" in batch.errors["b.yaml"]
    assert "time ran out" in batch.errors["c.yaml"]
    assert batch.failed_child_responses == [{"returncode": 139, "worker_started": True}]


def test_the_retry_after_a_child_with_no_header_gets_the_looser_floor(
    tmp_path, monkeypatch
):
    """The control for the test above, under the same limit and the same 4.5 seconds
    left: the first child never wrote its header, so it never reached a template, and
    the retry the batch promises is the templates' only chance. It starts, with every
    template still pending, because its floor is half the limit (4 seconds)."""
    clock = {"now": 1000.0}
    monkeypatch.setattr(cdk_nag_worker.time, "monotonic", lambda: clock["now"])
    seen = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen.append((list(pending), timeout))
        clock["now"] += 3.5
        if len(seen) == 1:
            return (
                [],
                "the cdk-nag worker process exited 1 before answering: x",
                False,
                {"returncode": 1},
            )
        return [NOT_CFN for _ in pending], None, False, {"returncode": 0}

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=8.0, values=()
    )

    batch._evaluate(list(batch.templates), {})

    assert [pending for pending, _ in seen] == [
        ["a.yaml", "b.yaml", "c.yaml"],
        ["a.yaml", "b.yaml", "c.yaml"],
    ]
    assert seen[1][1] == pytest.approx(4.5)
    assert batch.errors == {}
    assert set(batch.answers) == {"a.yaml", "b.yaml", "c.yaml"}


def test_a_batch_with_no_timeout_bounds_nothing(tmp_path, monkeypatch):
    seen = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen.append(timeout)
        if len(seen) == 1:
            return (
                [NOT_CFN],
                "the cdk-nag worker process exited 1 before answering: x",
                False,
                {"returncode": 1},
            )
        return [NOT_CFN for _ in pending], None, False, {"returncode": 0}

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=None, values=()
    )

    batch._evaluate(list(batch.templates), {})

    assert seen == [None, None]


# ---------------------------------------------------------------------------
# A child the runner could not stop, outside a timeout
# ---------------------------------------------------------------------------


def test_a_child_that_could_not_be_stopped_fails_the_rest_now(tmp_path, monkeypatch):
    """At the base the reason read 'exited None' and the rest went to a new child."""
    monkeypatch.setattr(
        f"{SUBPROCESS_UTILS}.run_command_with_output_handling",
        _header_only_runner(
            {"returncode": None, "could_not_stop": True, "stderr": "wait failed"}
        ),
    )

    answers, reason, fail_rest, recorded = cdk_nag_worker._run_child(
        ["a.yaml", "b.yaml"], {}, tmp_path / "out", tmp_path, 30.0, ()
    )

    assert answers == []
    assert fail_rest is True
    assert COULD_NOT_STOP_REASON in reason
    assert "exited None" not in reason
    assert "no new worker was started" in reason
    assert recorded.get("could_not_stop") is True


def test_no_second_child_starts_beside_one_that_could_not_be_stopped(
    tmp_path, monkeypatch
):
    calls = []

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        calls.append(list(pending))
        return (
            [],
            f"the cdk-nag worker did not finish, and {COULD_NOT_STOP_REASON}.",
            True,
            {"returncode": None, "could_not_stop": True},
        )

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    batch = cdk_nag_worker._Batch(
        ["a.yaml", "b.yaml", "c.yaml"], tmp_path, tmp_path, timeout=30.0, values=()
    )

    batch._evaluate(list(batch.templates), {})

    assert calls == [["a.yaml", "b.yaml", "c.yaml"]]
    assert set(batch.errors) == {"a.yaml", "b.yaml", "c.yaml"}
    assert batch.could_not_stop_response is not None


def test_a_child_with_no_exit_status_is_not_said_to_have_exited_none(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        f"{SUBPROCESS_UTILS}.run_command_with_output_handling",
        _header_only_runner({"returncode": None, "stderr": "gone"}),
    )

    _, reason, fail_rest, _ = cdk_nag_worker._run_child(
        ["a.yaml"], {}, tmp_path / "out", tmp_path, 30.0, ()
    )

    assert fail_rest is False
    assert "exited None" not in reason
    assert "ended without an exit status" in reason
    assert "gone" in reason


def test_a_child_with_an_exit_status_still_names_it(tmp_path, monkeypatch):
    monkeypatch.setattr(
        f"{SUBPROCESS_UTILS}.run_command_with_output_handling",
        _header_only_runner({"returncode": 3, "stderr": "boom"}),
    )

    _, reason, _, _ = cdk_nag_worker._run_child(
        ["a.yaml"], {}, tmp_path / "out", tmp_path, 30.0, ()
    )

    assert "exited 3 before answering: boom" in reason


# ---------------------------------------------------------------------------
# An OSError across the boundary
# ---------------------------------------------------------------------------


def test_an_os_error_crosses_with_its_errno_and_file_names():
    """At the base kind was 'other' and the parent rebuilt a plain Exception."""
    raised = FileNotFoundError(2, "No such file or directory", "/tree/t\\x1b.yaml")

    answer = cdk_nag_worker._raised_answer(raised)

    assert answer["kind"] == "os"
    assert answer["type"] == "FileNotFoundError"
    assert answer["errno"] == 2
    assert answer["strerror"] == "No such file or directory"
    assert answer["filename"] == "/tree/t\\x1b.yaml"
    assert answer["filename2"] is None

    with pytest.raises(OSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    rebuilt = excinfo.value
    assert type(rebuilt).__name__ == "FileNotFoundError"
    assert rebuilt.errno == 2
    assert rebuilt.strerror == "No such file or directory"
    assert rebuilt.filename == "/tree/t\\x1b.yaml"
    assert str(rebuilt) == str(raised)


def test_an_os_error_with_two_files_keeps_both():
    # Built with no code beside the errno, as an error the C library raised is: a
    # positional None in the fourth place would make Windows print "[WinError None]"
    # for the original as well as for any copy.
    raised = FileExistsError(17, "File exists", "/a")
    raised.filename2 = "/b"

    answer = cdk_nag_worker._raised_answer(raised)
    with pytest.raises(OSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    assert excinfo.value.filename == "/a"
    assert excinfo.value.filename2 == "/b"
    assert str(excinfo.value) == str(raised)


def test_a_rebuilt_os_error_is_the_builtin_subclass_the_child_raised():
    """A class made by name over OSError had the name and nothing else: an
    ``except PermissionError`` or an isinstance check in the parent missed it, because
    CPython maps errno to its subclass only when OSError itself is constructed."""
    raised = PermissionError(13, "Permission denied", "/tree/secret.yaml")

    answer = cdk_nag_worker._raised_answer(raised)
    with pytest.raises(PermissionError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    assert isinstance(excinfo.value, OSError)
    assert excinfo.value.errno == 13
    assert excinfo.value.filename == "/tree/secret.yaml"
    assert str(excinfo.value) == str(raised)


def test_an_os_error_carries_its_windows_error_code_across():
    """Windows prints the native code ("[WinError 5] ...") and the text of a rebuilt
    error without it read "[Errno 13]" there; the code crosses in the answer and is
    given back to the constructor, which every other platform reads and ignores."""
    raised = OSError(13, "Access is denied", "x")
    answer = cdk_nag_worker._raised_answer(raised)
    assert "winerror" in answer
    assert answer["winerror"] == getattr(raised, "winerror", None)

    # The wire form a Windows child would send; rebuilt on any platform.
    answer["winerror"] = 5
    with pytest.raises(OSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)
    assert excinfo.value.errno == 13
    assert excinfo.value.filename == "x"


class _RecordingOSError(OSError):
    """An OSError subclass that remembers the positional fields it was built from."""

    built_from: list = []

    def __init__(self, *args):
        type(self).built_from.append(args)
        super().__init__(*args)


def _rebuild_with_recorder(monkeypatch, **fields):
    """Rebuild an answer naming ``_RecordingOSError`` and return (error, fields)."""
    _RecordingOSError.built_from = []
    monkeypatch.setattr(
        cdk_nag_worker,
        "builtins",
        types.SimpleNamespace(_RecordingOSError=_RecordingOSError),
    )
    answer = {
        "status": "raised",
        "kind": "os",
        "type": "_RecordingOSError",
        "message": "",
        "errno": 13,
        "strerror": "Access is denied",
        "filename": "x",
        "filename2": None,
        "winerror": None,
        **fields,
    }
    with pytest.raises(_RecordingOSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)
    assert len(_RecordingOSError.built_from) == 1
    return excinfo.value, _RecordingOSError.built_from[0]


def test_a_rebuilt_os_error_gets_no_windows_code_when_the_child_had_none(monkeypatch):
    """The fourth positional field is the native code: Windows stores a None there as
    the error's winerror and prints "[WinError None]" where the original printed
    "[Errno 13]". The three fields the child's error had are what the rebuild gets,
    on every platform."""
    rebuilt, fields = _rebuild_with_recorder(monkeypatch)

    assert fields == (13, "Access is denied", "x")
    assert rebuilt.errno == 13
    assert rebuilt.filename == "x"
    assert "WinError" not in str(rebuilt)
    assert str(rebuilt) == str(OSError(13, "Access is denied", "x"))


def test_a_rebuilt_os_error_keeps_a_second_file_without_a_windows_code(monkeypatch):
    """With no native code there is no constructor slot for the second file name, so
    it is set on the rebuilt error, where the text reads it."""
    rebuilt, fields = _rebuild_with_recorder(
        monkeypatch,
        errno=2,
        strerror="No such file or directory",
        filename="a",
        filename2="b",
    )

    assert fields == (2, "No such file or directory", "a")
    assert rebuilt.filename2 == "b"
    assert str(rebuilt) == "[Errno 2] No such file or directory: 'a' -> 'b'"


def test_a_rebuilt_os_error_gets_the_windows_code_the_child_had(monkeypatch):
    """An int native code crosses as the fourth field, the second file name as the
    fifth: the construction the code's own text is built from."""
    _, fields = _rebuild_with_recorder(monkeypatch, winerror=5, filename2="b")

    assert fields == (13, "Access is denied", "x", 5, "b")


def test_an_os_error_on_a_file_descriptor_keeps_the_descriptor():
    """An integer filename (a descriptor) prints as ": 3"; it was dropped as not a
    path, and the suffix with it."""
    raised = OSError(9, "Bad file descriptor", 3)

    answer = cdk_nag_worker._raised_answer(raised)
    assert answer["filename"] == 3
    with pytest.raises(OSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    assert excinfo.value.filename == 3
    assert str(excinfo.value) == str(raised)


def test_a_rebuilt_descriptor_error_is_rendered_by_error_text_without_raising():
    """The scanner renders a rebuilt error through ``error_text``, not ``str``; an
    integer filename must cross that reader too (it names no path, so the text is the
    error's own), and never raise inside the scanner's except handler."""
    from automated_security_helper.utils.error_text import (
        error_text,
        os_error_without_named_file,
    )

    answer = cdk_nag_worker._raised_answer(OSError(9, "Bad file descriptor", 3))
    with pytest.raises(OSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    text = error_text(excinfo.value)
    assert "Bad file descriptor" in text and text.endswith(": 3"), text
    assert os_error_without_named_file(excinfo.value, "/tree/t.yaml") == text


def test_a_rebuilt_blocking_io_error_keeps_the_builtin_class():
    """BlockingIOError reads an int third field as characters_written, not as a
    filename, and refuses nothing: the rebuilt error is the builtin class, with the
    descriptor moved to that field and no path in its text."""
    answer = cdk_nag_worker._raised_answer(
        BlockingIOError(11, "Resource temporarily unavailable", "/tree/t.yaml")
    )
    answer["filename"] = 3
    with pytest.raises(BlockingIOError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    assert type(excinfo.value) is BlockingIOError
    assert excinfo.value.characters_written == 3
    assert excinfo.value.filename is None
    assert str(excinfo.value) == "[Errno 11] Resource temporarily unavailable"


def test_an_os_error_without_an_errno_keeps_its_text():
    raised = OSError("socket closed")

    answer = cdk_nag_worker._raised_answer(raised)
    with pytest.raises(OSError) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)

    assert str(excinfo.value) == "socket closed"
    assert type(excinfo.value).__name__ == "OSError"


def test_a_plain_exception_still_crosses_as_before():
    answer = cdk_nag_worker._raised_answer(ValueError("bad"))

    assert answer["kind"] == "other"
    with pytest.raises(Exception) as excinfo:
        cdk_nag_worker._raise_as_reported(answer)
    assert not isinstance(excinfo.value, OSError)
    assert type(excinfo.value).__name__ == "ValueError"


# ---------------------------------------------------------------------------
# The request file
# ---------------------------------------------------------------------------


def _request_recording_child(requests):
    """A stand-in for run_command_with_output_handling whose child keeps the request
    it is handed in ``requests`` and writes the protocol header at the path the
    command line ends with. For another command line it reads and writes nothing."""

    def fake(command, **kwargs):
        if cdk_nag_worker._CHILD_BOOTSTRAP in command:
            requests.append(json.loads(Path(command[-2]).read_text(encoding="utf-8")))
            Path(command[-1]).write_text(
                json.dumps({"protocol": cdk_nag_worker.PROTOCOL_VERSION}) + "\n",
                encoding="utf-8",
            )
        return {"returncode": 1, "stderr": ""}

    return fake


def test_every_path_in_the_request_is_absolute(tmp_path, monkeypatch):
    """At the base the caller's relative spellings were written as given."""
    requests = []
    fake = _request_recording_child(requests)

    monkeypatch.setattr(f"{SUBPROCESS_UTILS}.run_command_with_output_handling", fake)
    monkeypatch.chdir(tmp_path)

    cdk_nag_worker._run_child(
        ["rel/t.yaml"],
        {"outdir": "rel/out", "scan_root": "rel", "nag_packs": None},
        Path("rel/out"),
        Path("."),
        None,
        (),
    )

    request = requests[0]
    assert Path(request["cwd"]).is_absolute()
    assert (
        request["cwd"] == tmp_path.resolve().as_posix()
        or request["cwd"] == tmp_path.as_posix()
    )
    assert all(Path(t).is_absolute() for t in request["templates"])
    assert request["templates"][0].endswith("/rel/t.yaml")
    assert Path(request["options"]["outdir"]).is_absolute()
    assert Path(request["options"]["scan_root"]).is_absolute()
    assert request["options"]["nag_packs"] is None


def test_the_request_recording_stand_in_touches_no_path_of_another_command_line(
    tmp_path, monkeypatch
):
    """Only the cdk-nag child's own command line has its request read and its
    response written. Another command line, run from the working directory, reads
    nothing and creates nothing."""
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    request = tmp_path / "request.json"
    request.write_text(json.dumps({"templates": []}), encoding="utf-8")
    requests = []
    other = ["python", "-c", "pass", str(request), "response.jsonl"]

    _request_recording_child(requests)(other)

    assert requests == []
    assert sorted(path.name for path in cwd.iterdir()) == []


# ---------------------------------------------------------------------------
# Reading the response
# ---------------------------------------------------------------------------


def test_the_response_is_read_in_bounded_pieces(tmp_path, monkeypatch):
    """At the base one read asked for the cap plus one byte, a 512 MiB buffer."""
    response = tmp_path / "response.jsonl"
    lines = [json.dumps({"protocol": cdk_nag_worker.PROTOCOL_VERSION})]
    lines += [json.dumps(NOT_CFN) for _ in range(3)]
    response.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sizes = []
    real_fdopen = os.fdopen

    class Recording:
        def __init__(self, inner):
            self._inner = inner

        def read(self, n=-1):
            sizes.append(n)
            return self._inner.read(n)

        def fileno(self):
            return self._inner.fileno()

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, *exc):
            return self._inner.__exit__(*exc)

    monkeypatch.setattr(
        os,
        "fdopen",
        lambda fd, *args, **kwargs: Recording(real_fdopen(fd, *args, **kwargs)),
    )

    answers = cdk_nag_worker._read_answers(response)

    assert len(answers) == 3
    assert sizes, "the response was never read"
    assert max(sizes) <= cdk_nag_worker._READ_CHUNK_BYTES
    assert max(sizes) < cdk_nag_worker._MAX_RESPONSE_BYTES


# ---------------------------------------------------------------------------
# The level the child collects at
# ---------------------------------------------------------------------------


def test_the_child_collects_what_the_last_resort_would_show(monkeypatch):
    """At the base an "ash" logger with no handler fell back to WARNING, dropping the
    debug records the last resort shows in-process at a debug gate."""
    logger = ash_log.ASH_LOGGER
    monkeypatch.setattr(logger, "handlers", [])
    monkeypatch.setattr(logger, "propagate", False)
    monkeypatch.setattr(logger, "disabled", False)
    original_level = logger.level
    original_gate = ash_log._LAST_RESORT.level
    logger.setLevel(logging.DEBUG)
    ash_log.configure_last_resort_level(logging.DEBUG)
    try:
        assert cdk_nag_worker._lowest_kept_log_level() == logging.DEBUG
    finally:
        logger.setLevel(original_level)
        ash_log._LAST_RESORT.setLevel(original_gate)


def test_the_child_collects_nothing_below_the_last_resorts_gate(monkeypatch):
    logger = ash_log.ASH_LOGGER
    monkeypatch.setattr(logger, "handlers", [])
    monkeypatch.setattr(logger, "propagate", False)
    monkeypatch.setattr(logger, "disabled", False)
    original_level = logger.level
    original_gate = ash_log._LAST_RESORT.level
    logger.setLevel(logging.DEBUG)
    ash_log.configure_last_resort_level(logging.ERROR)
    try:
        assert cdk_nag_worker._lowest_kept_log_level() == logging.ERROR
    finally:
        logger.setLevel(original_level)
        ash_log._LAST_RESORT.setLevel(original_gate)


def test_a_handlers_level_still_decides_when_one_is_attached(monkeypatch):
    logger = ash_log.ASH_LOGGER
    handler = logging.Handler(level=logging.INFO)
    monkeypatch.setattr(logger, "handlers", [handler])
    monkeypatch.setattr(logger, "propagate", False)
    monkeypatch.setattr(logger, "disabled", False)
    original_level = logger.level
    logger.setLevel(logging.DEBUG)
    try:
        assert cdk_nag_worker._lowest_kept_log_level() == logging.INFO
    finally:
        logger.setLevel(original_level)


# ---------------------------------------------------------------------------
# The batchless seam's scratch directory
# ---------------------------------------------------------------------------


def test_a_batchless_call_with_no_outdir_uses_a_scratch_directory(
    tmp_path, monkeypatch
):
    """At the base the work root was the process's working directory."""
    seen = {}

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen["work_root"] = Path(work_root)
        seen["existed"] = Path(work_root).is_dir()
        return [NOT_CFN for _ in pending], None, False, {"returncode": 0}

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)
    monkeypatch.chdir(tmp_path)

    assert cdk_nag_worker.run_cdk_nag_against_cfn_template(tmp_path / "t.yaml") is None

    assert seen["work_root"] != Path.cwd()
    assert seen["existed"] is True
    assert Path(tempfile.gettempdir()) in seen["work_root"].parents
    assert not seen["work_root"].exists()
    assert not (tmp_path / cdk_nag_worker._WORK_DIR_NAME).exists()


def test_a_batchless_call_with_an_outdir_keeps_it(tmp_path, monkeypatch):
    seen = {}

    def fake_run_child(
        pending, options, work_root, cwd, timeout, values, *, declared_timeout=None
    ):
        seen["work_root"] = Path(work_root)
        return [NOT_CFN for _ in pending], None, False, {"returncode": 0}

    monkeypatch.setattr(cdk_nag_worker, "_run_child", fake_run_child)

    assert (
        cdk_nag_worker.run_cdk_nag_against_cfn_template(
            tmp_path / "t.yaml", outdir=tmp_path / "out"
        )
        is None
    )

    assert seen["work_root"] == tmp_path / "out"


# ---------------------------------------------------------------------------
# Membership
# ---------------------------------------------------------------------------


def test_batch_membership_is_a_set_lookup(tmp_path):
    batch = cdk_nag_worker._Batch(["a.yaml", "b.yaml"], tmp_path, tmp_path)
    assert isinstance(batch._template_keys, frozenset)
    assert batch._template_keys == {"a.yaml", "b.yaml"}


# ---------------------------------------------------------------------------
# Redaction of the child's stderr
# ---------------------------------------------------------------------------


def test_a_value_holding_an_escape_code_is_hidden_from_the_reason(
    tmp_path, monkeypatch
):
    """At the base the stderr was stripped of its codes BEFORE the redaction read it,
    so a value that itself holds a code was never matched and printed whole in its
    stripped spelling."""
    value = "SUPER\x1b[0mSECRETVALUE"
    monkeypatch.setattr(
        f"{SUBPROCESS_UTILS}.run_command_with_output_handling",
        _header_only_runner({"returncode": 1, "stderr": f"token {value} refused\n"}),
    )

    _, reason, _, _ = cdk_nag_worker._run_child(
        ["a.yaml"], {}, tmp_path / "out", tmp_path, 30.0, (value,)
    )

    assert "SUPERSECRETVALUE" not in reason, reason
    assert value not in reason, reason
    assert "\x1b" not in reason, reason


def test_a_value_split_by_a_code_in_the_text_is_still_hidden(tmp_path, monkeypatch):
    """The control: the stripped pass redact_then_split keeps is what catches this."""
    value = "SUPERSECRETVALUE"
    monkeypatch.setattr(
        f"{SUBPROCESS_UTILS}.run_command_with_output_handling",
        _header_only_runner(
            {"returncode": 1, "stderr": "token SUPER\x1b[KSECRETVALUE refused\n"}
        ),
    )

    _, reason, _, _ = cdk_nag_worker._run_child(
        ["a.yaml"], {}, tmp_path / "out", tmp_path, 30.0, (value,)
    )

    assert value not in reason, reason
    assert "\x1b" not in reason, reason
