"""A refused run that kept a flag does not say its tool returned the exit code ASH chose.

For a run that kept a flag, ``exit_code`` is ASH's pick: 130 for a cancel, 125 for a
rejected result, 128 plus the signal's number for a tool a signal ASH did not send ended,
and 124 for a timeout. The tool never returned it. ``_refuse_rejected_exit_code`` worded
the first two that way ("its run was cancelled while its tool ran, so ASH recorded exit
code 130") and wrote "its tool exited with code N" for the other two. For a timeout ASH
could not stop, the failure description then added "no exit code: ASH could not stop the
tool", so the one message said the tool exited with a code and that it had none, about a
tool that may still be running.

What the cases pin, through the refusal the template and the overriding scanners raise:

* each of the four flags says ASH recorded the code, and none says its tool exited with
  it;
* a timeout whose tool ASH could not stop names no exit code at all, and says the run is
  not a completed one;
* the control: a run that kept no flag says its tool exited with the code, because it did.
"""

from __future__ import annotations

import pytest

from tests.unit.base.scanner_support import build_scanner

pytestmark = pytest.mark.unit

#: Each flag a run can keep that has a code of ASH's: the code, and how the run ended.
FLAGGED = {
    "cancelled": (130, "was cancelled while its tool ran"),
    "result_rejected": (125, "returned a result ASH rejected"),
    "signaled": (137, "was ended by a signal ASH did not send"),
    "timed_out": (124, "timed out"),
}


def _refusal(plugin_context, flag, code, *, could_not_stop=False, results_file=None):
    """The error ``_refuse_rejected_exit_code`` raises for a run that ended with *code*
    and kept *flag* (none when *flag* is None)."""
    scanner = build_scanner(plugin_context)
    scanner.exit_code = code
    if flag is not None:
        scanner._scan_kept_flag = (flag, "recorded by the run")
    if could_not_stop:
        scanner._scan_could_not_stop = "timed_out"
    with pytest.raises(Exception) as raised:
        scanner._refuse_rejected_exit_code(results_file)
    return raised.value


@pytest.mark.parametrize("flag", sorted(FLAGGED))
def test_a_flagged_run_says_ash_recorded_its_exit_code(plugin_context, flag):
    code, ended = FLAGGED[flag]

    text = str(_refusal(plugin_context, flag, code))

    assert f"its run {ended}, so ASH recorded exit code {code}" in text, text
    assert "exited with code" not in text, text


@pytest.mark.parametrize("flag", sorted(FLAGGED))
def test_a_flagged_run_says_it_through_the_failure_description_too(
    plugin_context, tmp_path, flag
):
    """An overriding scanner passes its results file, and the refusal is then described
    with the code the run recorded beside it, as the verdict on that code."""
    code, ended = FLAGGED[flag]

    text = str(
        _refusal(plugin_context, flag, code, results_file=tmp_path / "results.sarif")
    )

    assert f"its run {ended}, so ASH recorded exit code {code}" in text, text
    assert "exited with code" not in text, text


def test_a_timeout_ash_could_not_stop_names_no_exit_code(plugin_context, tmp_path):
    """The code the timeout recorded is not one the tool returned, and the tool may
    still be running: the refusal says the run is not a completed one, with no number."""
    text = str(
        _refusal(
            plugin_context,
            "timed_out",
            124,
            could_not_stop=True,
            results_file=tmp_path / "results.sarif",
        )
    )

    assert "its run timed out, so it is not a completed run" in text, text
    assert "no exit code: ASH could not stop the tool" in text, text
    assert "exited with code" not in text, text
    assert "124" not in text, text


def test_a_timeout_ash_could_not_stop_names_no_exit_code_without_the_description(
    plugin_context,
):
    """The template raises the refusal without a results file and describes it
    itself, so the refusal alone must not carry a number either."""
    text = str(_refusal(plugin_context, "timed_out", 124, could_not_stop=True))

    assert "its run timed out, so it is not a completed run" in text, text
    assert "exited with code" not in text, text
    assert "124" not in text, text


def test_the_control_a_run_that_kept_no_flag_says_its_tool_exited_with_the_code(
    plugin_context,
):
    text = str(_refusal(plugin_context, None, 7))

    assert "its tool exited with code 7" in text, text
    assert "ASH recorded exit code" not in text, text
