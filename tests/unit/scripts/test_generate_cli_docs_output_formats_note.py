# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every command that takes ``--output-formats`` has the note about its values.

scripts/generate_cli_docs.py adds a note to the ``--output-formats`` row of the CLI
reference: the values that write a report and the values that are accepted and write
nothing. The note was keyed to the command path ``scan``. When ``ash scan`` became a
group, with the subjects ``fs`` and ``workspace``, no command had that path any more, and
the generator went on exiting 0 with the note on no row: not on ``ash scan fs`` and
``ash scan workspace``, not on ``ash`` itself, which runs the same scan, and not on
``ash merge`` and ``ash results merge``, which check the values against the same list.

What is asserted:

* Every command that takes the option, found by the walk of the click tree that writes
  the page, has the note in its row of the page the generator renders.
* The note is one text, the same on every row.
* Every key of the generator's table of notes names an option of a command in the tree.
  A key that names nothing is silent, because the generator does not say that its note
  was never written, so the next move of a command would leave another one. The key
  that went dead here is planted to show that the check finds it.
* A value that a reporter of a bundled plugin module writes is not said to name no
  reporter. The report phase writes the report of any loaded reporter whose name is
  the value, so ``s3`` writes one when ``ash_plugin_modules`` names the AWS module; the
  note listed it with ``aggregated`` because it read the built-in reporters only. The
  values the note says name no reporter are those no reporter writes, built in or in a
  plugin module, and the note still names every accepted value. Read on a planted pair
  and on the reporters this build ships, both found through ``_plugin_reference``'s
  ``discover``, which is how the generator learns the reporters.
* Each accepted value is in the sentence of the reporter that writes it: a value of a
  built-in reporter among those that write a report, a value only a reporter of a
  plugin module writes in the sentence that says its module must be loaded, and a value
  no reporter writes among those said to name none. A note with a value in the sentence
  of the other kind of reporter fails the check, shown on a planted note.
* A reporter of a plugin module whose name is not an accepted value is refused as a
  built-in one is, and the note names it in a sentence of its own. It is never folded
  into the sentence of the built-in reporters that are refused, which would say that
  every reporter of a plugin module is refused.
* One page reads the reporters in one discovery pass, however many options have a note
  that lists them.
"""

from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import pytest
import typer.main

from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

#: The option, as one of the names it is declared under.
OPTION = "--output-formats"

#: The first words of the note, which is written after the help of the option.
NOTE_OPENS = "Values that write a report:"

#: The key the table of notes held when ``scan`` stopped taking the option: the path of
#: a command that exists, with an option that command does not have.
DEAD_KEY = (("scan",), OPTION)

#: A key whose path is no command at all.
ABSENT_KEY = (("no-such-command",), OPTION)


@pytest.fixture
def cli_docs(script_loader, monkeypatch):
    module = script_loader("generate_cli_docs")
    reference = _plugin_reference()
    # The note lists the reporters this build has, which plugin discovery finds.
    # Discovery answers with one built-in reporter, and what is asserted does not
    # depend on which reporters there are.
    planted = [_reporter(reference, "sarif", reference.BUILTIN_PACKAGE)]

    def discover(kind):
        return list(planted) if kind == "reporter" else []

    monkeypatch.setattr(reference, "discover", discover)
    # And where the generator would hold the name had it imported it once.
    monkeypatch.setattr(module, "discover", discover, raising=False)
    return module


@pytest.fixture
def root():
    return typer.main.get_command(app)


def _first_long_name(param) -> str:
    """The name the generator keys a note to: the first of the option's long names."""
    longs = [name for name in param.opts if name.startswith("--")]
    return longs[0] if longs else ""


def _commands_taking_the_option(cli_docs, root) -> list:
    """``(path, param)`` of every ``--output-formats`` in the tree, found by the walk
    that writes the page."""
    return [
        (path, param)
        for path, command, _context in cli_docs.iter_commands(root)
        for param in command.params
        if OPTION in param.opts
    ]


def _row(page: str, anchor: str) -> str:
    marker = f'<a id="{anchor}"></a>'
    rows = [line for line in page.splitlines() if marker in line]
    assert len(rows) == 1, f"{anchor}: {len(rows)} rows"
    return rows[0]


def _dead_keys(cli_docs, root) -> list:
    """The keys of the table of notes that name no option of any command in the tree."""
    options = {
        tuple(path): {_first_long_name(param) for param in command.params}
        for path, command, _context in cli_docs.iter_commands(root)
    }
    return sorted(
        (path, name)
        for path, name in cli_docs.VALUE_NOTES
        if name not in options.get(path, set())
    )


def test_the_row_of_every_command_that_takes_the_option_has_the_note(cli_docs, root):
    taking = _commands_taking_the_option(cli_docs, root)
    # A walk that found too few commands would pass the check below without reading
    # their rows. These three are the commands that run a scan.
    found = {tuple(path) for path, _param in taking}
    assert found >= {(), ("scan", "fs"), ("scan", "workspace")}, found

    page, _stats = cli_docs.generate(root)

    without = [
        " ".join(["ash", *path])
        for path, param in taking
        if NOTE_OPENS not in _row(page, cli_docs.param_anchor(path, param))
    ]
    assert without == [], f"no note under {OPTION} of: {without}"


def test_the_note_is_one_text_on_every_row(cli_docs, root):
    notes = {
        cli_docs._value_note(path, param)
        for path, param in _commands_taking_the_option(cli_docs, root)
    }

    assert len(notes) == 1, notes
    assert next(iter(notes)).startswith(NOTE_OPENS), notes


def test_every_key_of_the_table_of_notes_names_an_option_of_a_command(cli_docs, root):
    assert _dead_keys(cli_docs, root) == []


def test_a_key_that_names_no_command_or_no_option_of_it_is_found(
    cli_docs, root, monkeypatch
):
    monkeypatch.setitem(cli_docs.VALUE_NOTES, DEAD_KEY, cli_docs._output_formats_note)
    monkeypatch.setitem(cli_docs.VALUE_NOTES, ABSENT_KEY, cli_docs._output_formats_note)

    assert _dead_keys(cli_docs, root) == sorted([DEAD_KEY, ABSENT_KEY])


#: The sentence of the note that lists the accepted values no reporter writes.
NO_REPORTER = "Values that name no reporter and write no report"

#: The end of the lead-in of the sentence that lists the accepted values a reporter of a
#: plugin module writes once its module is loaded and the reporter is enabled.
WHEN_LOADED = "the reporter is enabled"

SCRIPTS = Path(__file__).resolve().parents[3] / "scripts"


def _plugin_reference():
    """The module the generator reads the reporters from, imported by its bare name as
    the generator imports it, so a patch of it is the generator's."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return importlib.import_module("_plugin_reference")
    finally:
        sys.path.remove(str(SCRIPTS))


def _accepted() -> list:
    """The values ``--output-formats`` accepts."""
    from automated_security_helper.core.enums import ExportFormat

    return [f.value for f in ExportFormat]


def _reporter(reference, name: str, package: str):
    """A reporter record as discovery writes one: *name*, declared by *package*."""
    return reference.Plugin(
        cls=object,
        package=package,
        kind="reporter",
        config_cls=None,
        name=name,
        enabled=True,
        options_cls=None,
    )


def _names(text: str) -> set:
    """The values the note puts in backticks in *text*."""
    return set(re.findall(r"`([^`]+)`", text))


def _values_of(note: str, lead_in: str) -> set | None:
    """The values that the sentence of *note* with *lead_in* before its list names, or
    None when the note has no such sentence."""
    sentence = re.search(rf"{lead_in} ([^.]*)\.", note)
    return None if sentence is None else _names(sentence.group(1))


def _assert_each_value_is_in_its_sentence(
    note: str, builtin: set, in_modules: set
) -> None:
    """Each accepted value is in the sentence of the reporter that writes it.

    A value that a reporter in *builtin* writes is among those that write a report. A
    value that only a reporter in *in_modules* writes is in the sentence that says its
    plugin module must be loaded and the reporter enabled, which the note leaves out
    when no value is. A value no reporter writes is among those said to name none. The
    note names every accepted value.
    """
    accepted = _accepted()
    writes = {value for value in accepted if value in builtin}
    loaded = {value for value in accepted if value in in_modules - builtin}
    nothing = {value for value in accepted if value not in builtin | in_modules}

    named = _values_of(note, NOTE_OPENS)
    assert named is not None, f"no sentence opens with {NOTE_OPENS!r}: {note}"
    assert named == writes, f"among the values that write a report: {sorted(named)}"

    # The note has no sentence for the values of plugin modules when there are none.
    named = _values_of(note, f"{WHEN_LOADED}:")
    assert named == (loaded or None), f"among the values written when loaded: {named}"

    named = _values_of(note, f"{NO_REPORTER}:")
    assert named is not None, f"no sentence opens with {NO_REPORTER!r}: {note}"
    written = sorted(named & (builtin | in_modules))
    assert written == [], f"values a reporter writes, said to name none: {written}"
    assert named == nothing, note
    unnamed = sorted(set(accepted) - _names(note))
    assert unnamed == [], f"accepted values the note does not name: {unnamed}"


def test_a_plugin_module_reporters_value_is_not_said_to_name_no_reporter(
    script_loader, monkeypatch
):
    """A planted pair: ``sarif`` built in, and ``s3`` declared by the AWS module."""
    module = script_loader("generate_cli_docs")
    reference = _plugin_reference()
    planted = [
        _reporter(reference, "sarif", reference.BUILTIN_PACKAGE),
        _reporter(reference, "s3", f"{reference.PLUGIN_ROOT}.ash_aws_plugins"),
    ]
    # The control: one reporter of the pair is built in and the other is not, and the
    # one of the module is an accepted value, so the note can put it in a wrong place.
    assert [plugin.builtin for plugin in planted] == [True, False]
    assert "s3" in _accepted()

    def discover(kind):
        return list(planted) if kind == "reporter" else []

    monkeypatch.setattr(reference, "discover", discover)
    # And where the generator would hold the name had it imported it once.
    monkeypatch.setattr(module, "discover", discover, raising=False)

    note = module._output_formats_note(None)

    _assert_each_value_is_in_its_sentence(note, {"sarif"}, {"s3"})


def test_a_refused_reporter_of_a_plugin_module_has_a_sentence_of_its_own(
    script_loader, monkeypatch
):
    """A reporter of a plugin module whose name is no accepted value is refused as a
    built-in one is, and the note names it in a sentence of its own: the sentence of
    the built-in reporters that are refused does not speak for it."""
    module = script_loader("generate_cli_docs")
    reference = _plugin_reference()
    aws = f"{reference.PLUGIN_ROOT}.ash_aws_plugins"
    planted = [
        _reporter(reference, "aggregated", reference.BUILTIN_PACKAGE),
        _reporter(reference, "asff", reference.BUILTIN_PACKAGE),
        _reporter(reference, "aws-security-hub", reference.BUILTIN_PACKAGE),
        _reporter(reference, "planted-only-reporter", reference.BUILTIN_PACKAGE),
        _reporter(reference, "s3", aws),
        _reporter(reference, "planted-module-reporter", aws),
    ]
    # The controls: four of the reporters are built in and two are not, the ``s3`` of
    # the module is an accepted value, and neither planted name is.
    assert [plugin.builtin for plugin in planted] == [True] * 4 + [False] * 2
    accepted = _accepted()
    assert "s3" in accepted
    assert "planted-only-reporter" not in accepted
    assert "planted-module-reporter" not in accepted

    def discover(kind):
        return list(planted) if kind == "reporter" else []

    monkeypatch.setattr(reference, "discover", discover)
    # And where the generator would hold the name had it imported it once.
    monkeypatch.setattr(module, "discover", discover, raising=False)

    note = module._output_formats_note(None)

    built_in = _values_of(note, "Built-in reporters that are refused:")
    in_modules = _values_of(note, "Reporters in plugin modules that are refused:")
    assert built_in == {"planted-only-reporter"}, note
    assert in_modules is not None, f"no sentence names the module reporter: {note}"
    assert in_modules == {"planted-module-reporter"}, note
    assert "so are the reporters in plugin modules" not in note
    _assert_each_value_is_in_its_sentence(
        note,
        {"aggregated", "asff", "aws-security-hub", "planted-only-reporter"},
        {"s3", "planted-module-reporter"},
    )


def test_the_sentence_check_refuses_a_module_value_among_the_values_that_write_a_report(
    script_loader, monkeypatch
):
    """The planted pair again, with ``s3`` moved into the sentence of the values that
    write a report and out of its own: every accepted value is still named and none is
    said to name no reporter, and the check that reads each value in its sentence
    refuses the note all the same."""
    module = script_loader("generate_cli_docs")
    reference = _plugin_reference()
    planted = [
        _reporter(reference, "sarif", reference.BUILTIN_PACKAGE),
        _reporter(reference, "s3", f"{reference.PLUGIN_ROOT}.ash_aws_plugins"),
    ]

    def discover(kind):
        return list(planted) if kind == "reporter" else []

    monkeypatch.setattr(reference, "discover", discover)
    # And where the generator would hold the name had it imported it once.
    monkeypatch.setattr(module, "discover", discover, raising=False)

    note = module._output_formats_note(None)
    added = note.replace(f"{NOTE_OPENS} `sarif`.", f"{NOTE_OPENS} `sarif`, `s3`.")
    assert added != note, note
    moved = re.sub(rf" [^.]*{WHEN_LOADED}: `s3`\.", "", added)
    assert moved != added, added

    _assert_each_value_is_in_its_sentence(note, {"sarif"}, {"s3"})
    with pytest.raises(AssertionError):
        _assert_each_value_is_in_its_sentence(moved, {"sarif"}, {"s3"})


def test_the_shipped_reporters_leave_only_unwritten_values_naming_no_reporter(
    script_loader,
):
    """The same, on the reporters discovery finds in this build: the built-in ones and
    those of the bundled plugin modules."""
    module = script_loader("generate_cli_docs")
    found = _plugin_reference().discover("reporter")
    in_modules = sorted(
        plugin.name
        for plugin in found
        if not plugin.builtin and plugin.name in _accepted()
    )
    # The control: a bundled plugin module writes an accepted value, so the check
    # below reads a value the note can get wrong.
    assert in_modules, sorted((plugin.name, plugin.builtin) for plugin in found)

    note = module._output_formats_note(None)

    _assert_each_value_is_in_its_sentence(
        note,
        {plugin.name for plugin in found if plugin.builtin},
        {plugin.name for plugin in found if not plugin.builtin},
    )


def test_one_page_reads_the_reporters_in_one_discovery_pass(
    script_loader, monkeypatch, root
):
    """Plugin discovery imports every plugin package, and the page has several options
    with a note that lists the reporters: it reads them once, not once per note."""
    module = script_loader("generate_cli_docs")
    reference = _plugin_reference()
    planted = [_reporter(reference, "sarif", reference.BUILTIN_PACKAGE)]
    calls = []

    def discover(kind):
        calls.append(kind)
        return list(planted) if kind == "reporter" else []

    monkeypatch.setattr(reference, "discover", discover)
    # And where the generator would hold the name had it imported it once.
    monkeypatch.setattr(module, "discover", discover, raising=False)

    page, _stats = module.generate(root)

    # The control: the notes were written, so the one pass is what fed them.
    assert NOTE_OPENS in page
    assert calls == ["reporter"], calls
