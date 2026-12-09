# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""select_profile answers a patch the same for a right and a wrong guess of a
value the profile read from the environment.

The cells hold for any mechanism: each sends the same ops twice, once with the
value the variable holds and once with another, and compares the two whole
responses with the guess written as ``GUESS``. A ``test`` op is aimed at the
setting that holds the value, at what holds that setting, and inside its text;
a ``copy`` or ``move`` takes the setting somewhere a ``test`` op then reads.
Where both guesses bind a profile that holds a reference, the responses are the
same by construction, so those cells also read the session copy each call wrote
and compare the two apart from the guess, which is written as ``GUESS`` or, where
it is a list, set aside.

Where a comparison can take place, the same op at a setting the profile writes as
text is the control. At a setting the policy denies (an ``ignore_paths`` entry)
the operation answers a right and a wrong guess byte for byte alike whatever the
profile wrote there, so the control pins the same uniformity. Anywhere else the
control is where the answers differ: a ``test`` op's right guess binds the profile
and its wrong one is refused, and a client's write binds for both. A control for a
value the load reshapes (a path anchored and folded, a list split from text, a
respelled name) writes the variable's own text, so the load reshapes it the same
way and a right guess that binds there is what the load gives. The uniform answer
for the value read from the environment is then the reading of the reference, and
not a refusal made before the op is read.

The cells, in file order:

- ``CASES`` and ``MOVES``: ``test`` ops at, above and inside a setting, and a
  ``copy`` or ``move`` followed by a ``test`` op where the value landed.
- Folded path: bandit's ``config_file`` read from a variable that holds a relative
  path with a ``..``, which the load anchors at the profile's directory and folds.
- Chosen base: the base a variable names writes a relative path, which the load
  takes from the base's directory, so the configuration holds what the variable
  gave. A ``test`` op at bandit's ``config_file``; the ``project_name`` refusal, a
  client's ``project_name`` equal to that path, refused at bandit's option; and the
  cfn-guard entry refusal, an op at ``rules_paths``' first entry that leaves the
  path to be refused at the second.
- A client's entry beside a reference the profile's own ``patch`` placed, in
  bandit's ``additional_formats``: both guesses bind and the copy holds the reference.
- ``output_formats`` made of one reference's text: a ``test`` op at the list and at
  its entry, a ``replace`` then a ``test``, an op at an entry, an ``override_yaml``.
- A respelled value: the reporter's ``output_format``, which its field lowercases.
- An earlier op of the patch that leaves the patched document invalid.
- The ``-``/``_`` twin key: a base reads ``rule-set.limit`` beside its own
  ``rule_set``.
- A marked value no rewrite describes, built directly through
  ``apply_runtime_patch``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence

import pytest
import yaml

pytestmark = pytest.mark.unit

PROJECT = "ash-canary-7f3e-0123456789"
PATH_VALUE = "ash-canary-7f3e-path-0123456789"
LITERAL = "literal-control-0123456789"
OTHER = "ash-canary-0000-9876543210"

PROFILE = (
    "project_name: ${ASH_PROBE_PROJECT}\n"
    "global_settings:\n"
    "  ignore_paths:\n"
    "    - path: ${ASH_PROBE_PATH}\n"
    "      reason: vendored\n"
    f"    - path: {LITERAL}\n"
    "      reason: kept\n"
    "  mcp:\n"
    "    runtime_overrides:\n"
    "      enabled: true\n"
    "      allowed_paths:\n"
    "        - /project_name\n"
    "        - /project_name/**\n"
    "        - /global_settings/ignore_paths\n"
    "        - /global_settings/ignore_paths/**\n"
    "      denied_paths: []\n"
)


@pytest.fixture
def select_for(tmp_path, monkeypatch):
    """Call select_profile with fresh session state, as a client does, for a
    profile whose text the cell gives: ``select_for(text)`` returns the function
    that sends ops to that profile, or, with ops None, an ``override_yaml``."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.cli.mcp_tools import mcp_select_profile

    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    monkeypatch.setenv("ASH_MCP_TRANSPORT", "stdio")
    monkeypatch.setenv("ASH_MCP_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    monkeypatch.delenv("ASH_CONFIG", raising=False)

    def _for(text: str):
        profile = tmp_path / "operator.ash.yaml"
        profile.write_text(text, encoding="utf-8")

        def _select(
            ops: Optional[List[Dict[str, Any]]], override_yaml: Optional[str] = None
        ) -> Dict[str, Any]:
            profile_registry.clear_profile_registry()
            profile_registry.clear_all_session_state()
            profile_registry.set_profile_registry(
                profile_registry.register_profiles([f"op={profile}"])
            )
            try:
                return mcp_select_profile(
                    "op",
                    patch_ops=ops,
                    override_yaml=override_yaml,
                    session_id="session-a",
                )
            finally:
                profile_registry.clear_profile_registry()
                profile_registry.clear_all_session_state()

        return _select

    return _for


@pytest.fixture
def select(select_for, monkeypatch):
    """``select_for(PROFILE)``, with the two variables PROFILE reads."""
    monkeypatch.setenv("ASH_PROBE_PROJECT", PROJECT)
    monkeypatch.setenv("ASH_PROBE_PATH", PATH_VALUE)
    return select_for(PROFILE)


def _neutral(result: Dict[str, Any], guess: str) -> str:
    """The response with the guess written as GUESS. A short guess (one
    character) is replaced only where it stands quoted, as an op's value."""
    text = json.dumps(result, sort_keys=True)
    if len(guess) >= 8:
        return text.replace(guess, "GUESS")
    for quoted, neutral in (
        (f'\\"{guess}\\"', '\\"GUESS\\"'),
        (json.dumps(guess), '"GUESS"'),
        (f"'{guess}'", "'GUESS'"),
    ):
        text = text.replace(quoted, neutral)
    return text


class _Replies(NamedTuple):
    """What select_profile answered to the same ops for a right guess and for a
    wrong one: each response, whether the two are the same text with each guess
    written as ``GUESS`` (a boolean, so a failure does not print the value), and
    the text of the session copy each call wrote, None where it wrote none."""

    right: Dict[str, Any]
    wrong: Dict[str, Any]
    same: bool
    right_copy: Optional[str]
    wrong_copy: Optional[str]

    def __repr__(self) -> str:
        # What a failed assertion prints of the object it read: neither a
        # response nor a copy, which can hold the guess.
        return "_Replies(...)"


def _session_copy(response: Dict[str, Any]) -> Optional[str]:
    """The text of the session copy *response* names, None for a refusal. Read as
    soon as the call returns: the next call writes the same file."""
    if response.get("success") is True and response.get("config_path"):
        return Path(response["config_path"]).read_text(encoding="utf-8")
    return None


def _ask_both(select, ops_for, right: str, wrong: str) -> _Replies:
    """Send the ops for a right guess and for a wrong one, once each."""
    right_response = select(ops_for(right))
    right_copy = _session_copy(right_response)
    wrong_response = select(ops_for(wrong))
    return _Replies(
        right_response,
        wrong_response,
        _neutral(right_response, right) == _neutral(wrong_response, wrong),
        right_copy,
        _session_copy(wrong_response),
    )


def _held_at(copy: str, pointer: str) -> Any:
    """What the session copy *copy* holds at *pointer*, a path as a patch names it."""
    node: Any = yaml.safe_load(copy)
    for segment in pointer.strip("/").split("/"):
        node = node[int(segment)] if isinstance(node, list) else node[segment]
    return node


def _is_a_patch_answer(result: Dict[str, Any]) -> bool:
    """Whether *result* is select_profile's own answer to a patch: a structured,
    non-empty response whose success flag is a boolean, that is either the bound
    profile (``mode`` inherit_and_patch and a ``config_path``) or the patch's
    refusal (``patch denied: ...`` with no ``error_type``). A registry that does
    not hold the profile, a busy session workspace or a failed write answers in
    other shapes, so a pipeline that never reached the patch is not one. Read
    from mcp_tools._select_profile; a boolean, so a failure prints no value."""
    if not isinstance(result, dict) or not result:
        return False
    success = result.get("success")
    if success is True:
        path = result.get("config_path")
        return (
            result.get("mode") == "inherit_and_patch"
            and isinstance(path, str)
            and bool(path)
        )
    if success is False:
        error = result.get("error")
        return (
            isinstance(error, str)
            and error.startswith("patch denied: ")
            and "error_type" not in result
        )
    return False


def _assert_reads_the_reference(
    select, ops_for, right: str, wrong: str, from_the_environment: bool
) -> None:
    """The pair of checks a ``test`` op at a setting makes. Read from the
    environment, the setting holds the reference its file wrote, so a right guess
    and a wrong one are refused alike, by the patch and not before the op is read.
    Written as text (the control), a right guess binds the profile and a wrong one
    is refused, so the answers differ."""
    replies = _ask_both(select, ops_for, right, wrong)
    right_response, wrong_response = replies.right, replies.wrong
    # A boolean, so a failure does not print the value.
    same = replies.same
    if from_the_environment:
        assert same, "the response tells a right guess from a wrong one"
        # The uniform answer is the pipeline's own: the patch's refusal, for
        # both, and not a refusal made before the op is read.
        assert _is_a_patch_answer(right_response), "the right guess got no patch answer"
        assert _is_a_patch_answer(wrong_response), "the wrong guess got no patch answer"
        assert right_response["success"] is False
    else:
        assert not same, "the control: the answer does not depend on the guess"
        assert right_response["success"] is True, (
            "the control: the right guess did not bind the profile"
        )
        assert wrong_response["success"] is False, (
            "the control: the wrong guess was not refused"
        )


def test_select_profile_answers_a_patch_both_ways(select):
    """The uniform answers below mean something only if the pipeline can answer
    both ways: a patch that applies binds the profile, a test op whose value the
    profile does not hold is refused with the patch's own error. Both aim at
    /project_name, which the profile allows and the always-denied paths do not
    cover (ignore_paths is always denied, so a write there is refused whatever
    the profile allows)."""
    bound = select([{"op": "replace", "path": "/project_name", "value": "x"}])
    assert _is_a_patch_answer(bound), "a patch that applies is not bound"
    assert bound["success"] is True

    refused = select([{"op": "test", "path": "/project_name", "value": "x"}])
    assert _is_a_patch_answer(refused), "a refused patch is not answered as one"
    assert refused["success"] is False
    assert "patch apply failed" in refused["error"]


def _entry(path: str, reason: str) -> Dict[str, Any]:
    """An ignore_paths entry as the configuration's dump holds it, every field.

    ``expires`` is the canonical spelling (``expiration`` is a deprecated alias,
    removed in v4), and the model adds ``client_supplied`` to every entry
    (models/core.py), so a test op's value equals the as-written dump only in
    this shape.
    """
    return {
        "path": path,
        "reason": reason,
        "expires": None,
        "client_supplied": False,
    }


# Each case: the ops for a guess at the setting read from the environment, the
# value it holds, and the same ops at the setting written as text with its text
# (None where no comparison can take place in the text, as inside it).
CASES = [
    pytest.param(
        lambda g: [{"op": "test", "path": "/project_name", "value": g}],
        PROJECT,
        None,
        None,
        id="test-at-a-setting",
    ),
    pytest.param(
        lambda g: [
            {"op": "test", "path": "/global_settings/ignore_paths/0/path", "value": g}
        ],
        PATH_VALUE,
        lambda g: [
            {"op": "test", "path": "/global_settings/ignore_paths/1/path", "value": g}
        ],
        LITERAL,
        id="test-at-a-list-entry-s-setting",
    ),
    pytest.param(
        lambda g: [
            {
                "op": "test",
                "path": "/global_settings/ignore_paths/0",
                "value": _entry(g, "vendored"),
            }
        ],
        PATH_VALUE,
        lambda g: [
            {
                "op": "test",
                "path": "/global_settings/ignore_paths/1",
                "value": _entry(g, "kept"),
            }
        ],
        LITERAL,
        id="test-above-at-the-entry",
    ),
    pytest.param(
        lambda g: [
            {
                "op": "test",
                "path": "/global_settings/ignore_paths",
                "value": [_entry(g, "vendored"), _entry(LITERAL, "kept")],
            }
        ],
        PATH_VALUE,
        None,
        None,
        id="test-above-at-the-list",
    ),
    pytest.param(
        lambda g: [{"op": "test", "path": "/project_name/0", "value": g}],
        PROJECT[0],
        None,
        None,
        id="test-inside-a-setting",
    ),
    pytest.param(
        lambda g: [
            {
                "op": "test",
                "path": "/global_settings/ignore_paths/0/path/0",
                "value": g,
            }
        ],
        PATH_VALUE[0],
        None,
        None,
        id="test-inside-a-list-entry-s-setting",
    ),
]


@pytest.mark.parametrize(("ops_for", "right", "twin_ops_for", "text"), CASES)
def test_a_right_guess_is_answered_as_a_wrong_one(
    select, ops_for, right, twin_ops_for, text
):
    wrong = "#" if len(right) == 1 else OTHER
    # A boolean, so a failure does not print the value.
    same = _ask_both(select, ops_for, right, wrong).same
    assert same, "the response tells a right guess from a wrong one"
    if twin_ops_for is not None:
        # The control: at a setting the profile writes as text, the answer is
        # uniform as well. Measured at an ignore_paths entry, which the shipped
        # policy denies: the operation answers a right and a wrong guess byte for
        # byte alike, so the control pins that uniformity at the literal-written
        # entry too.
        control = _ask_both(select, twin_ops_for, text, OTHER)
        uniform = control.same
        assert uniform, "the control: the response tells a right guess from a wrong one"
        # And the uniform answer is the pipeline's own: both responses are
        # structured patch answers, so a blanket refusal or a load failure that
        # answers alike does not pass for it.
        assert _is_a_patch_answer(control.right), (
            "the control: the right guess got no patch answer"
        )
        assert _is_a_patch_answer(control.wrong), (
            "the control: the wrong guess got no patch answer"
        )


TO = "/global_settings/ignore_paths/1/reason"

MOVES = [
    pytest.param(
        lambda op, g: [
            {"op": op, "from": "/project_name", "path": TO},
            {"op": "test", "path": TO, "value": g},
        ],
        PROJECT,
        id="from-a-setting",
    ),
    pytest.param(
        lambda op, g: [
            {"op": op, "from": "/global_settings/ignore_paths/0/path", "path": TO},
            {"op": "test", "path": TO, "value": g},
        ],
        PATH_VALUE,
        id="from-a-list-entry-s-setting",
    ),
    pytest.param(
        lambda op, g: [
            {
                "op": op,
                "from": "/global_settings/ignore_paths/0",
                "path": "/global_settings/ignore_paths/-",
            },
            # A copy lands after both entries, a move after the one left.
            {
                "op": "test",
                "path": f"/global_settings/ignore_paths/{2 if op == 'copy' else 1}",
                "value": _entry(g, "vendored"),
            },
        ],
        PATH_VALUE,
        id="from-the-entry",
    ),
]


@pytest.mark.parametrize("op", ["copy", "move"])
@pytest.mark.parametrize(("ops_for", "right"), MOVES)
def test_a_value_copied_or_moved_is_answered_as_a_wrong_guess(
    select, op, ops_for, right
):
    same = _ask_both(select, lambda g: ops_for(op, g), right, OTHER).same
    assert same, "the response tells a right guess from a wrong one"
    # The control: the test op that follows, aimed at the text the profile
    # writes where the value would land, is answered uniformly too. Measured:
    # the entry is an ignore_paths one, which the shipped policy denies, and the
    # operation answers a right and a wrong guess byte for byte alike there, so
    # the uniform answer is the contract at this entry as well.
    literal_ops = lambda g: [{"op": "test", "path": TO, "value": g}]  # noqa: E731
    control = _ask_both(select, literal_ops, "kept", OTHER)
    uniform = control.same
    assert uniform, "the control: the response tells a right guess from a wrong one"
    # The uniform answer is the pipeline's own patch answer, not a blanket
    # refusal or a load failure that answers alike.
    assert _is_a_patch_answer(control.right), (
        "the control: the right guess got no patch answer"
    )
    assert _is_a_patch_answer(control.wrong), (
        "the control: the wrong guess got no patch answer"
    )


CONFIG_FILE = "/scanners/bandit/options/config_file"
FOLDED = "../shared-6d0a/x-6d0a.yaml"


def _runtime_overrides_block(*allowed: str) -> str:
    """The ``global_settings`` block of a profile that lets a client aim ops at the
    ``allowed`` paths and denies none of them: ``replace_default_denied_paths``
    lifts the shipped denials, which would refuse an op at a scanner's config file
    before the op is read."""
    return (
        "global_settings:\n"
        "  mcp:\n"
        "    runtime_overrides:\n"
        "      enabled: true\n"
        "      allowed_paths:\n"
        + "".join(f"        - {path}\n" for path in allowed)
        + "      denied_paths: []\n"
        "      replace_default_denied_paths: true\n"
    )


def _scanner_profile(config_file: str) -> str:
    """A profile that sets bandit's ``config_file`` and lets a client aim ops at
    it, with the shipped denial of that file lifted (``_runtime_overrides_block``)."""
    return (
        "scanners:\n"
        "  bandit:\n"
        "    options:\n"
        f"      config_file: {config_file}\n" + _runtime_overrides_block(CONFIG_FILE)
    )


@pytest.mark.parametrize(
    "from_the_environment",
    [
        pytest.param(True, id="folded-path-read-from-the-environment"),
        pytest.param(False, id="literal-path-control"),
    ],
)
def test_a_test_op_at_a_folded_operator_path_answers_the_same_for_any_guess(
    select_for, tmp_path, monkeypatch, from_the_environment
):
    """A profile reads bandit's ``config_file`` from a variable that holds
    ``../shared-6d0a/x-6d0a.yaml``. The load anchors it at the profile's directory
    and folds the ``..`` out, so the configuration holds an absolute path that
    contains neither the variable's text nor its reference. A ``test`` op reads the
    configuration as its file wrote it, which is that directory and the reference,
    so the op names the setting the same way for the path the configuration holds
    (the right guess) and for another of its length (the wrong one), and the two
    answers are alike. The control is the profile that writes the variable's text
    itself: the load anchors and folds it the same way, so a right guess binds it
    only when ``right`` is the path the load gives, and a wrong one is refused.
    The answers at this setting can then tell the guesses apart, where nothing
    hides the value."""
    monkeypatch.setenv("ASH_PROBE_FOLDED", FOLDED)
    right = os.path.normpath(os.path.join(os.path.realpath(tmp_path), FOLDED))
    wrong = right.replace("6d0a", "0000")
    select = select_for(
        _scanner_profile("${ASH_PROBE_FOLDED}" if from_the_environment else FOLDED)
    )

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "test", "path": CONFIG_FILE, "value": guess}]

    _assert_reads_the_reference(select, ops_for, right, wrong, from_the_environment)


#: What a chosen base writes for bandit's ``config_file``: a relative path, which
#: the load takes from the base's directory.
BASE_CONFIG_FILE = "lit-2a9f/bandit.yaml"
BASE_BANDIT = (
    f"scanners:\n  bandit:\n    options:\n      config_file: {BASE_CONFIG_FILE}\n"
)


@pytest.fixture
def chosen_base(select_for, tmp_path, monkeypatch):
    """Make a profile that extends ``teams-4c7e/base.yaml``, written as the base
    text the cell gives, named by a variable (``from_the_environment``) or by the
    profile's own text, and lets a client aim ops at the policy's paths. Returns
    ``(select, right)``: the function that sends ops to the profile, and the path
    the load makes of the base's first relative path, which it takes from the
    base's directory."""

    def _make(from_the_environment: bool, base_text: str, first: str, policy: str):
        monkeypatch.setenv("ASH_PROBE_TEAM_BASE", "teams-4c7e/base.yaml")
        base = tmp_path / "teams-4c7e" / "base.yaml"
        base.parent.mkdir()
        base.write_text(base_text, encoding="utf-8")
        right = os.path.normpath(
            os.path.join(os.path.realpath(tmp_path), "teams-4c7e", *first.split("/"))
        )
        extends = (
            "${ASH_PROBE_TEAM_BASE}" if from_the_environment else "teams-4c7e/base.yaml"
        )
        return select_for(f"extends: {extends}\n" + policy), right

    return _make


@pytest.mark.parametrize(
    "from_the_environment",
    [
        pytest.param(True, id="chosen-base"),
        pytest.param(False, id="named-base-control"),
    ],
)
def test_a_test_op_at_a_relative_path_a_chosen_base_writes_answers_the_same_for_any_guess(
    chosen_base, from_the_environment
):
    """A profile extends a base, and the base writes bandit's ``config_file``
    itself as a relative path. Where a variable names the base (``chosen-base``),
    the load takes the path from a directory that holds what the variable gave, so
    the configuration holds an absolute path with that text in it. A ``test`` op
    reads the configuration as its files wrote it, which is ``<value>`` and the
    path as the base wrote it, so the op names the setting the same way for the
    path the configuration holds (the right guess) and for another of its length
    (the wrong one), and the two answers are alike. The control is the profile
    whose own text names the base: nothing there is a value, so a right guess binds
    the profile and a wrong one is refused."""
    select, right = chosen_base(
        from_the_environment,
        BASE_BANDIT,
        BASE_CONFIG_FILE,
        _runtime_overrides_block(CONFIG_FILE),
    )
    wrong = right.replace("2a9f", "0000")

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "test", "path": CONFIG_FILE, "value": guess}]

    _assert_reads_the_reference(select, ops_for, right, wrong, from_the_environment)


#: cfn-guard's ``rules_paths``, as a patch names it: the document an op applies to
#: is dumped by field name.
RULES = "/scanners/cfn_guard/options/rules_paths"


@pytest.mark.parametrize(
    "from_the_environment",
    [
        pytest.param(True, id="chosen-base"),
        pytest.param(False, id="named-base-control"),
    ],
)
def test_a_client_value_equal_to_a_chosen_bases_relative_path_is_answered_as_another(
    chosen_base, from_the_environment
):
    """A profile extends a base, the base writes bandit's ``config_file`` itself as
    a relative path, and the profile lets a client change ``project_name``. Where a
    variable names the base (``chosen-base``), the path holds the base's
    directory, which is part of what the variable gave, so the session copy is
    refused at bandit's ``config_file``, the place the profile holds the path, for a
    ``project_name`` equal to that absolute path (the right guess) and for another
    of its length (the wrong one) alike. Refused where the text first stood, the
    right guess was refused at ``project_name`` and the wrong one at bandit's option.
    The control is the profile whose own text names the base: no path there holds a
    value, so the client's change binds the profile for both."""
    select, right = chosen_base(
        from_the_environment,
        BASE_BANDIT,
        BASE_CONFIG_FILE,
        _runtime_overrides_block("/project_name"),
    )
    wrong = right.replace("2a9f", "0000")

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "replace", "path": "/project_name", "value": guess}]

    replies = _ask_both(select, ops_for, right, wrong)
    # A boolean, so a failure does not print the value.
    same = replies.same
    assert same, "the response tells a right guess from a wrong one"
    for result in (replies.right, replies.wrong):
        if from_the_environment:
            assert result["success"] is False, "the profile was written to a session"
            assert result["error_type"] == "environment_value_in_longer_string"
            named = "at scanners.bandit.options.config_file," in result["error"]
            assert named, "the refusal does not name the place the profile holds it"
        else:
            assert _is_a_patch_answer(result), "the control: no patch answer"
            assert result["success"] is True, "the control: the change did not bind"


@pytest.mark.parametrize(
    "entries, op",
    [
        pytest.param(
            ("lit-a1c4/a.guard", "lit-b2d5/b.guard"),
            "replace",
            id="a-write-over-the-first-of-two",
        ),
        pytest.param(("lit-a1c4/a.guard",), "add", id="an-insert-before-it"),
    ],
)
@pytest.mark.parametrize(
    "from_the_environment",
    [
        pytest.param(True, id="chosen-base"),
        pytest.param(False, id="named-base-control"),
    ],
)
def test_a_chosen_bases_relative_path_is_refused_where_the_patch_left_it_for_any_guess(
    chosen_base, from_the_environment, entries, op
):
    """A base that a variable names (``chosen-base``) writes cfn-guard's
    ``rules_paths`` itself, as relative paths the load takes from the base's
    directory. A client's op at the list's first entry writes over the first of two
    such paths (``a-write-over-the-first-of-two``), or puts an entry before the only
    one (``an-insert-before-it``). The copy is refused at the second entry either
    way: there the first path's place holds the client's text, and here the path
    moved to that entry. The answer is the same for a value equal to the first
    path (the right guess) and for another of its length (the wrong one). Refused
    where the text first stood, the right guess was refused at the first entry and
    the wrong one at the second. The control is the profile whose own text names
    the base, where the op binds the profile for both."""
    select, right = chosen_base(
        from_the_environment,
        "scanners:\n  cfn-guard:\n    options:\n      rules_paths:\n"
        + "".join(f"        - {entry}\n" for entry in entries),
        entries[0],
        _runtime_overrides_block(RULES, RULES + "/**"),
    )
    wrong = right.replace("a1c4", "0000")

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": op, "path": RULES + "/0", "value": guess}]

    replies = _ask_both(select, ops_for, right, wrong)
    # A boolean, so a failure does not print the value.
    same = replies.same
    assert same, "the response tells a right guess from a wrong one"
    for result in (replies.right, replies.wrong):
        if from_the_environment:
            assert result["error_type"] == "environment_value_in_longer_string"
            named = "at scanners.cfn_guard.options.rules_paths.1," in result["error"]
            assert named, "the refusal does not name the entry the patch left it at"
        else:
            assert _is_a_patch_answer(result), "the control: no patch answer"
            assert result["success"] is True, "the control: the op did not bind"


#: bandit's ``additional_formats``, as a patch names it: a plain list of strings
#: that no validator reshapes and the load does not anchor as paths, and that no
#: ``ALWAYS_DENIED_PATHS`` entry reaches, so a client's op there reaches the
#: session copy. An op under a section the floor denies whole (semgrep's,
#: ``/scanners/semgrep/**``) is refused before any copy is written, for any guess.
EXTRA_FORMATS = "/scanners/bandit/options/additional_formats"
EXTRA_FORMAT_VALUE = "ash-canary-7f3e-fmt-0123456789"
EXTRA_FORMAT_REFERENCE = "${ASH_PROBE_EXTRA_FORMAT}"


@pytest.mark.parametrize(
    "with_a_patch",
    [
        pytest.param(True, id="a-profile-with-a-patch"),
        pytest.param(False, id="a-profile-without-one-control"),
    ],
)
def test_a_client_entry_beside_a_reference_a_profiles_patch_placed_answers_the_same_for_any_guess(
    select_for, monkeypatch, with_a_patch
):
    """A profile reads the one entry of bandit's ``additional_formats`` from a
    variable, and a client's op adds an entry before it: the value after a ``/``
    (the right guess) or another text of its length after one (the wrong one).
    Where the profile has a ``patch`` of its own (``a-profile-with-a-patch``), that
    patch places every reference it follows at a list position it does not
    measure, and the client's copy read the reference into every entry of its list
    by shape: the right guess was refused at the client's index and the wrong one
    bound the profile. The copy reads the reference only at the entry the client's
    patch moved it to, so both bind. The control is the same profile without a
    ``patch``, whose reference keeps its position, where both bind.

    Both bind, so the response is the same by construction. The session copy is
    where a right guess could still differ, so each copy is read: with the guess
    written as ``GUESS`` the two are the same text, the client's entry is
    ``/GUESS`` as the client wrote it, and the reference stands once, after it, at
    the entry the add moved it to."""
    monkeypatch.setenv("ASH_PROBE_EXTRA_FORMAT", EXTRA_FORMAT_VALUE)
    wrong = EXTRA_FORMAT_VALUE.replace("7f3e", "0000")
    own_patch = (
        "patch:\n  - op: replace\n    path: /project_name\n    value: team\n"
        if with_a_patch
        else ""
    )
    select = select_for(
        "project_name: operator\n"
        "scanners:\n"
        "  bandit:\n"
        "    options:\n"
        "      additional_formats:\n"
        f"        - {EXTRA_FORMAT_REFERENCE}\n"
        + own_patch
        + _runtime_overrides_block(EXTRA_FORMATS + "/**")
    )

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "add", "path": EXTRA_FORMATS + "/0", "value": "/" + guess}]

    replies = _ask_both(select, ops_for, EXTRA_FORMAT_VALUE, wrong)
    # A boolean, so a failure does not print the value.
    same = replies.same
    assert same, "the response tells a right guess from a wrong one"
    for result in (replies.right, replies.wrong):
        assert _is_a_patch_answer(result), "no patch answer"
        assert result["success"] is True, "the client's entry did not bind"
    copies = [
        replies.right_copy.replace(EXTRA_FORMAT_VALUE, "GUESS"),
        replies.wrong_copy.replace(wrong, "GUESS"),
    ]
    same_copy = copies[0] == copies[1]
    assert same_copy, "the session copy tells a right guess from a wrong one"
    for copy in copies:
        once = copy.count(EXTRA_FORMAT_REFERENCE) == 1
        assert once, "the session copy does not hold the reference once"
        placed = _held_at(copy, EXTRA_FORMATS) == ["/GUESS", EXTRA_FORMAT_REFERENCE]
        assert placed, "the session copy does not hold the entry and then the reference"


#: What ``ASH_PROBE_FMT`` holds, which ``output_formats`` splits into two names, and
#: the reference a profile reads it with. A control writes the text itself.
FMT_TEXT = "sarif,html"
FMT_REFERENCE = "${ASH_PROBE_FMT}"


@pytest.mark.parametrize(
    "path, as_op_value, right, wrong",
    [
        pytest.param(
            "/output_formats",
            lambda guess: guess.split(","),
            FMT_TEXT,
            "sarif,xml",
            id="list",
        ),
        pytest.param(
            "/output_formats/0",
            lambda guess: guess,
            "sarif",
            "html",
            id="entry",
        ),
    ],
)
@pytest.mark.parametrize(
    "written, from_the_environment",
    [
        pytest.param(FMT_REFERENCE, True, id="from-the-environment"),
        pytest.param(FMT_TEXT, False, id="literal-control"),
    ],
)
def test_a_test_op_at_a_list_made_of_one_reference_answers_the_same_for_any_guess(
    select_for,
    monkeypatch,
    written,
    from_the_environment,
    path,
    as_op_value,
    right,
    wrong,
):
    """A profile reads ``output_formats`` from a variable that holds ``sarif,html``,
    which the field makes a list of two names. A ``test`` op reads the
    configuration as its file wrote it, which is the reference where the field made
    its entries of the variable's text, so an op at the list (``list``) or at its
    first entry (``entry``) names the setting the same way for the names the list
    holds (the right guess) and for others (the wrong one), and the two answers are
    alike. The control is the profile that writes the variable's text itself: the
    field splits it the same way, so a right guess binds it only when the names it
    holds are the ones the split gives, and a wrong one is refused."""
    monkeypatch.setenv("ASH_PROBE_FMT", FMT_TEXT)
    select = select_for(
        f"output_formats: {written}\n"
        + _runtime_overrides_block("/output_formats", "/output_formats/**")
    )

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "test", "path": path, "value": as_op_value(guess)}]

    _assert_reads_the_reference(select, ops_for, right, wrong, from_the_environment)


#: The policy a client's patch of ``output_formats`` needs: the list and below it.
_FORMATS_ALLOWED = _runtime_overrides_block("/output_formats", "/output_formats/**")


@pytest.mark.parametrize(
    "written",
    [
        pytest.param(FMT_REFERENCE, id="from-the-environment"),
        pytest.param(FMT_TEXT, id="literal-control"),
    ],
)
def test_a_replace_of_a_list_made_of_one_reference_then_a_test_of_it_answers_the_same_for_any_guess(
    select_for, monkeypatch, written
):
    """A profile reads ``output_formats`` from a variable that holds ``sarif,html``,
    and a client's patch replaces the whole list and then tests it. Once the
    ``replace`` wrote it, the list is the client's text, so the ``test`` reads the
    client's list, and the patch binds the profile alike for the names the variable
    gave (the right guess) and for others (the wrong one). Read as the reference
    while the client's list still started with the variable's names, the test
    refused the right guess and bound the wrong one. The control is the profile
    that writes the variable's text itself, where the same patch binds for both.

    Both bind, so the response is the same by construction. The session copy is
    where a right guess could still differ, so each copy is read: it holds the
    client's list as the client wrote it and no trace of the reference, for the
    names the variable gave as for others, and the two copies are the same apart
    from that list."""
    monkeypatch.setenv("ASH_PROBE_FMT", FMT_TEXT)
    select = select_for(f"output_formats: {written}\n" + _FORMATS_ALLOWED)
    right, wrong = FMT_TEXT, "sarif,csv"

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        names = guess.split(",")
        return [
            {"op": "replace", "path": "/output_formats", "value": names},
            {"op": "test", "path": "/output_formats", "value": names},
        ]

    replies = _ask_both(select, ops_for, right, wrong)
    # A boolean, so a failure does not print the value.
    same = replies.same
    assert same, "the response tells a right guess from a wrong one"
    for result in (replies.right, replies.wrong):
        assert _is_a_patch_answer(result), "the patch got no patch answer"
        assert result["success"] is True, "the client's own list did not bind"
    documents = []
    for guess, copy in ((right, replies.right_copy), (wrong, replies.wrong_copy)):
        # A boolean, so a failure does not print the copy.
        kept = FMT_REFERENCE in copy
        assert not kept, "the session copy keeps the reference"
        document = yaml.safe_load(copy)
        # The list is the guess, so it is set aside before the copies are compared.
        held = document.pop("output_formats") == guess.split(",")
        assert held, "the session copy does not hold the client's list as written"
        documents.append(document)
    same_copy = documents[0] == documents[1]
    assert same_copy, "the session copy tells a right guess from a wrong one"


@pytest.mark.parametrize(
    "first, at",
    [
        pytest.param(
            {"op": "replace", "path": "/output_formats/0", "value": "csv"},
            1,
            id="replace-an-entry",
        ),
        pytest.param(
            {"op": "remove", "path": "/output_formats/0"}, 0, id="remove-an-entry"
        ),
        pytest.param(
            {"op": "add", "path": "/output_formats/0", "value": "csv"},
            2,
            id="insert-an-entry",
        ),
    ],
)
@pytest.mark.parametrize(
    "written, from_the_environment",
    [
        pytest.param(FMT_REFERENCE, True, id="from-the-environment"),
        pytest.param(FMT_TEXT, False, id="literal-control"),
    ],
)
def test_an_op_at_an_entry_of_a_list_made_of_one_reference_is_refused_for_any_guess(
    select_for, monkeypatch, written, from_the_environment, first, at
):
    """A profile reads ``output_formats`` from a variable that holds ``sarif,html``.
    Every entry the field made of that text is part of the value, so an op at one of
    the list's entries is refused before it applies, and a ``test`` of the
    profile's own ``html`` after it (the right guess) is answered as one of
    ``markdown`` (the wrong one). Applied, the op left a list that no longer started
    with the variable's names, which the test then read as the names. The control
    is the profile that writes the variable's text itself: there the op applies, and
    the test binds the right guess and refuses the wrong one."""
    monkeypatch.setenv("ASH_PROBE_FMT", FMT_TEXT)
    select = select_for(f"output_formats: {written}\n" + _FORMATS_ALLOWED)

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [first, {"op": "test", "path": f"/output_formats/{at}", "value": guess}]

    replies = _ask_both(select, ops_for, "html", "markdown")
    # A boolean, so a failure does not print the value.
    same = replies.same
    if from_the_environment:
        assert same, "the response tells a right guess from a wrong one"
        from automated_security_helper.config.runtime_patch import (
            LIST_READ_FROM_THE_ENVIRONMENT_REFUSAL,
        )

        for result in (replies.right, replies.wrong):
            assert _is_a_patch_answer(result), "the op got no patch answer"
            refused = LIST_READ_FROM_THE_ENVIRONMENT_REFUSAL in result["error"]
            assert refused, "the op at an entry was not refused by the list's rule"
    else:
        assert not same, "the control: the answer does not depend on the guess"
        assert replies.right["success"] is True, (
            "the control: the right guess did not bind the profile"
        )
        assert replies.wrong["success"] is False, (
            "the control: the wrong guess was not refused"
        )


@pytest.mark.parametrize(
    "written, from_the_environment",
    [
        pytest.param(FMT_REFERENCE, True, id="from-the-environment"),
        pytest.param(FMT_TEXT, False, id="literal-control"),
    ],
)
def test_an_override_of_a_list_made_of_one_reference_answers_the_same_for_any_guess(
    select_for, monkeypatch, written, from_the_environment
):
    """A profile reads ``output_formats`` from a variable that holds ``sarif,html``
    and lets a client change ``project_name`` only. An ``override_yaml`` is the
    patch that turns the profile into it, computed against the profile as its file
    wrote it, as a ``test`` op reads it: the list is the reference there, so an
    override that writes the list is a ``replace`` of it whatever names it holds,
    and is refused alike for the names the variable gave (the right guess) and for
    others (the wrong one). Compared as the names, the right guess made no op and
    bound the profile. The control is the profile that writes the variable's text
    itself: an override holding its names changes nothing and binds, and one
    holding others is refused."""
    monkeypatch.setenv("ASH_PROBE_FMT", FMT_TEXT)
    block = _runtime_overrides_block("/project_name")
    select = select_for(f"output_formats: {written}\n" + block)

    def override_for(guess: str) -> str:
        return f"output_formats: [{guess.replace(',', ', ')}]\n" + block

    def select_override(text: str) -> Dict[str, Any]:
        return select(None, override_yaml=text)

    replies = _ask_both(select_override, override_for, FMT_TEXT, "sarif,csv")
    # A boolean, so a failure does not print the value.
    same = replies.same
    if from_the_environment:
        assert same, "the response tells a right guess from a wrong one"
        for result in (replies.right, replies.wrong):
            assert result["success"] is False, "the override was not refused"
            gated = result["error"].startswith("override denied: ")
            assert gated, "the override was not refused by the gate"
    else:
        assert not same, "the control: the answer does not depend on the guess"
        assert replies.right["success"] is True, (
            "the control: the right guess did not bind the profile"
        )
        assert replies.wrong["success"] is False, (
            "the control: the wrong guess was not refused"
        )


#: The unused-suppressions reporter's ``output_format``, as a patch names it: the
#: document a ``test`` op reads is dumped by field name.
FORMAT = "/reporters/unused_suppressions/options/output_format"


def _format_profile(written: str, also: Sequence[str] = ()) -> str:
    """A profile whose unused-suppressions reporter writes its ``output_format`` as
    *written*, and that lets a client aim ops at it and at each path of *also*."""
    return (
        "reporters:\n"
        "  unused-suppressions:\n"
        "    options:\n"
        f"      output_format: {written}\n" + _runtime_overrides_block(FORMAT, *also)
    )


@pytest.mark.parametrize(
    "written, from_the_environment",
    [
        pytest.param("${ASH_PROBE_FORMAT}", True, id="respelled-from-the-environment"),
        pytest.param("Markdown", False, id="literal-control"),
    ],
)
def test_a_test_op_at_a_respelled_value_answers_the_same_for_any_guess(
    select_for, monkeypatch, written, from_the_environment
):
    """A profile reads the reporter's ``output_format`` from a variable that holds
    ``Markdown``, which the field lowercases. A ``test`` op reads the configuration
    as its file wrote it, which is the reference, so it names the setting the same
    way for the text the configuration holds (the right guess) and for another
    (the wrong one), and the two answers are alike. The control is the profile that
    writes ``Markdown`` itself: a right guess binds it and a wrong one is refused."""
    monkeypatch.setenv("ASH_PROBE_FORMAT", "Markdown")
    select = select_for(_format_profile(written))

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "test", "path": FORMAT, "value": guess}]

    _assert_reads_the_reference(
        select, ops_for, "markdown", OTHER, from_the_environment
    )


def test_a_test_op_after_an_op_that_breaks_the_document_answers_the_same_for_any_guess(
    select_for, monkeypatch
):
    """An earlier op of the patch writes a value the model refuses, so the patched
    document is invalid when the ``test`` op reads it. The ``test`` op reads the
    configuration as its file wrote it, the base the operator registered, and never
    the client's document, so the invalid document does not change what it reads:
    the right guess and the wrong one are answered alike. A rule that validated the
    client's document to decide whether a place reads as a reference would turn
    itself off here, and the right guess would pass the op and fail the final
    validation where the wrong one fails the op."""
    monkeypatch.setenv("ASH_PROBE_FORMAT", "Markdown")
    enabled = "/reporters/unused_suppressions/enabled"
    select = select_for(_format_profile("${ASH_PROBE_FORMAT}", also=(enabled,)))

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [
            {"op": "replace", "path": enabled, "value": "not-a-bool"},
            {"op": "test", "path": FORMAT, "value": guess},
        ]

    # The precondition: the breaking op alone is applied and refused for the
    # patched configuration's validation, so it reaches the apply loop.
    breaking = select([ops_for(OTHER)[0]])
    assert breaking["success"] is False
    assert "patched config failed validation" in breaking["error"], breaking
    # A boolean, so a failure does not print the value.
    same = _ask_both(select, ops_for, "markdown", OTHER).same
    assert same, "the response tells a right guess from a wrong one"


#: A plugin option a base reads beside its own key's ``-``/``_`` twin, as a patch
#: names it: the dump an op applies to keys an undeclared plugin's section as its
#: files wrote it.
LIMIT = "/scanners/my-scanner/options/rule-set/limit"
LIMIT_VALUE = "ash-canary-4c1a-0123456789"


@pytest.mark.parametrize(
    "from_the_environment",
    [
        pytest.param(True, id="read-beside-its-twin"),
        pytest.param(False, id="literal-control"),
    ],
)
def test_a_test_op_at_a_bases_value_beside_its_own_keys_twin_answers_the_same_for_any_guess(
    select_for, tmp_path, monkeypatch, from_the_environment
):
    """A profile extends a base that reads ``rule-set.limit`` from a variable and
    also writes ``rule_set``, the ``-``/``_`` twin of ``rule-set``, and the profile
    writes ``rule_set.limit``. The merge takes the profile's ``rule_set`` to the
    base's own ``rule_set``, so ``rule-set.limit`` keeps the variable's value, and
    that is the profile's only place read from the environment. A ``test`` op reads
    the configuration as its files wrote it, which is the reference there, so the
    value the place holds (the right guess) and another of its length (the wrong
    one) are answered alike. The control is the base that writes the value as text:
    a right guess binds the profile and a wrong one is refused."""
    monkeypatch.setenv("ASH_PROBE_LIMIT", LIMIT_VALUE)
    written = "${ASH_PROBE_LIMIT}" if from_the_environment else LIMIT_VALUE
    (tmp_path / "base.yaml").write_text(
        "scanners:\n  my-scanner:\n    options:\n"
        f"      rule-set:\n        limit: {written}\n"
        "      rule_set:\n        other: 1\n",
        encoding="utf-8",
    )
    select = select_for(
        "extends: base.yaml\n"
        "scanners:\n  my-scanner:\n    options:\n"
        "      rule_set:\n        limit: later-3b1e\n" + _runtime_overrides_block(LIMIT)
    )
    right = LIMIT_VALUE
    wrong = LIMIT_VALUE.replace("4c1a", "0000")

    def ops_for(guess: str) -> List[Dict[str, Any]]:
        return [{"op": "test", "path": LIMIT, "value": guess}]

    _assert_reads_the_reference(select, ops_for, right, wrong, from_the_environment)


def test_a_test_op_at_a_marked_value_no_rewrite_describes_answers_the_same_for_any_guess():
    """A ``test`` op compares the configuration as its files wrote it. Where the
    base holds a value the loader marked as read from the environment (an external
    plugin's section keeps it as the loader gave it) and no rewrite of the base
    describes it, the op compares the reference that mark carries, as the results
    file's record writes such a value, so a right guess and a wrong one are refused
    alike. Built directly, through apply_runtime_patch: no load is known to leave a
    base with a marked value and no rewrite at all, so the cell pins the comparison
    itself. The control is the same base with the value unmarked: the op compares
    the value, so a right guess passes and a wrong one is refused."""
    from automated_security_helper.config.ash_config import (
        AshConfig,
        RuntimeOverridesConfig,
    )
    from automated_security_helper.config.runtime_patch import (
        RuntimePatchDeniedError,
        apply_runtime_patch,
    )
    from automated_security_helper.utils.redacted_model import env_resolved_scalar

    path = "/scanners/my-scanner/options/api-url"
    allowlist = RuntimeOverridesConfig(
        enabled=True,
        allowed_paths=[path],
        denied_paths=[],
        replace_default_denied_paths=True,
    )

    def answer(value: str, guess: str) -> str:
        base = AshConfig.model_validate(
            {"scanners": {"my-scanner": {"options": {"api-url": value}}}}
        )
        assert not base._written_references, "the base was built with a rewrite"
        try:
            apply_runtime_patch(
                base,
                [{"op": "test", "path": path, "value": guess}],
                allowlist=allowlist,
            )
        except RuntimePatchDeniedError as exc:
            # The refusal names the op and its path, never its value.
            return str(exc)
        return "bound"

    marked = env_resolved_scalar(PROJECT, "ASH_PROBE_PROJECT")
    # A boolean each, so a failure does not print the value.
    assert answer(marked, PROJECT) == answer(marked, OTHER), (
        "the op tells a right guess from a wrong one"
    )
    assert answer(marked, PROJECT) != "bound", "the right guess bound the base"
    # The control: unmarked, the value is compared as itself.
    assert answer(PROJECT, PROJECT) == "bound", (
        "the control: the right guess was refused"
    )
    assert answer(PROJECT, OTHER) != "bound", "the control: the wrong guess bound"
