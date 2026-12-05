# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The config-ref steps read a TOML config, and write one when the ref has none.

Why this file exists
--------------------
The step "Read the tool config files the config names from config-ref" parses the
fetched config with a short Python program of its own, run in the uv environment that
holds the installed ASH. ``tomllib`` is in the standard library from Python 3.11. The
``python-version`` input reaches setup-python as given, so a caller can still name 3.10
for an ASH release whose ``requires-python`` admits it, and there the program needs a
TOML reader from that environment. Every release from v3.0.0 through v3.7.1 declares
``toml`` for it. v3.8.0 declares ``tomli`` instead and keeps ``toml`` as a development
dependency only. The program imported ``toml`` and nothing else, so a TOML config failed
with ASH v3.8.0 on Python 3.10, at an import error that named a module that release does
not bring.

The step before it, "Read the ASH config from config-ref", has a part here too. With
``config-ref-missing: defaults``, a ref that has no file at ``config`` gets an empty
config written in its place, and ASH and the program below both read that file by its
name. It was ``{}`` for every name. That is an empty mapping in YAML and JSON and not a
TOML document, so for a TOML ``config`` the program stopped on it, in the one case the
input exists for: the pull request that adds a repository's first config. An empty file
is the empty config for a TOML name, except ``pyproject.toml``, which ASH reads only
through its ``[tool.ash]`` table and refuses without one.

What this asserts
-----------------
1. With ``tomllib`` present the program parses with it, whatever else is installed.
2. Without it the program parses with ``tomli`` when that is present, and with ``toml``
   when only that is. ``tomli`` goes first because it reads TOML 1.0.
3. What the reader returns is what the step goes on to use: an option in the parsed
   config is the one the step refuses.
4. With none of the three the step refuses in the form its other refusals take (an
   ``::error::`` line and exit 1), and the line names all three.
5. The extraction finds the program. This is a control: an extraction that found nothing,
   or some other text, would leave every other test here checking nothing.
6. With ``config-ref-missing: defaults`` and a ``config`` that its ref lacks, the file
   the first step writes for a TOML name, in any letter case, is read by the program's
   TOML branch (for ``pyproject.toml`` too, in a directory or not), and the step that
   runs the program accepts it.
7. ASH's own loader reads that file as the empty config a YAML ``{}`` is: the same
   document and the same model. This holds for a TOML name in any letter case (ASH
   takes the format from the suffix in either, and so does the program), and for a
   ``pyproject.toml`` wherever it sits (ASH reads it only through its ``[tool.ash]``
   table, and refuses a file without one). A name that only resembles it, such as
   ``not-pyproject.toml``, is a config at its top level and gets no such table.
8. A YAML or JSON name keeps ``{}``.
9. Text that is not TOML stops the program. The reader's own error class
   (``TOMLDecodeError`` for tomllib and tomli, ``TomlDecodeError`` for toml) goes to
   the excepthook the program installs, which prints the traceback. The exit status is
   1 and nothing is written to GITHUB_OUTPUT.
10. Controls for the checks of items 6 and 7: ``{}``, which the first step used to
    write for every name, is not a TOML document. The program stops on it under a TOML
    name and ASH's loader refuses it, so a first step that went back to writing it
    turns those checks red.
11. ASH resolves that file as the scan resolves a config it is given, without
    discovering the checkout's own config. An empty file is the shape a TOML name gets,
    so this is what would show an empty ``--config`` read as no config at all.

How it runs
-----------
The program is the heredoc of the workflow step, executed in this process. Each of the
three readers is either replaced in ``sys.modules`` by a stand-in or set to ``None``,
which makes ``import`` raise ``ModuleNotFoundError`` as it does on a Python that lacks
the module. A stand-in records that it was called and parses with this interpreter's
``tomllib``; text that is not TOML raises its own error class, spelled as that reader
spells it. An error the program does not catch goes to the excepthook the program
installed and ends the run with status 1, as it does in the interpreter. The stand-ins,
the environment and the excepthook are put back when the run ends. None of the configs
here names a file to fetch, so nothing reaches git.

The placeholder cases do reach git. They run the first step's own shell with the scratch
repository and step runner in tests/utils/config_ref_steps.py, which
test_required_scan_reads_the_base_branchs_config.py uses too. The repository's base
commit lacks the config, and the cases read the file the step wrote. Those are
integration tests; the rest of this file is unit.

What it does not cover
----------------------
A real Python 3.10 with the real ``tomli`` or ``toml`` installed, and the uv environment
that decides which of them is present. ASH's loader runs here on this interpreter, with
its ``tomllib``.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.config.config_sources import discover_config_source
from automated_security_helper.config.resolve_config import (
    load_config_file,
    resolve_config,
)
from automated_security_helper.core.exceptions import ASHConfigSourceError
from tests.utils import github_actions as ga
from tests.utils.config_ref_steps import (
    CONFIG_PATH,
    NEEDS_BASH_AND_GIT,
    SCAN_WORKFLOW,
    Repository,
    pull_request,
    run_config_ref_step,
)

STEP_ID = "config-ref-files"

#: The program the step hands to ``python -I -``: the text between the heredoc's opener
#: and its closing ``PY`` line, which YAML has already de-indented.
HEREDOC = re.compile(r"<<'PY'\n(.*?)\nPY\n", re.DOTALL)

#: The TOML readers, in the order the program should try them.
READERS = ("tomllib", "tomli", "toml")

#: A config with no tool config file to fetch: the step passes it on as it is.
PLAIN = 'project_name = "probe"\n'

#: A config naming a tool config outside the repository, which the step refuses by the
#: option's name. Only what the reader parsed can tell it that, and the refusal comes
#: before anything is fetched, so git never starts.
OUTSIDE = '[scanners.bandit.options]\nconfig_file = "../outside.yaml"\n'

#: Config names in lower case that the program reads as TOML.
#: `not-pyproject.toml` is a control: only a file named pyproject.toml is read
#: through a [tool.ash] table.
TOML_NAMES = (".ashrc.toml", "config/ash.toml", "not-pyproject.toml")

#: A pyproject.toml, wherever it sits: ASH reads its [tool.ash] table, and refuses the
#: file when it has none.
PYPROJECT_NAMES = ("pyproject.toml", "packages/api/pyproject.toml")

#: TOML names with capitals. ASH takes a file's format from its name in any letter case
#: (config_sources.is_toml_file and is_pyproject lower the name first), and the program
#: lowers it the same way, so it reads these as TOML too: `ASH.TOML` at its top level,
#: `sub/PyProject.TOML` through its [tool.ash] table.
CAPITAL_NAMES = ("ASH.TOML", "sub/PyProject.TOML")

#: Names that are not TOML. `toml/ash.yaml` is a control for a match on the word.
#: `.config/ash.json` is the one JSON name, and its directory starts with a dot.
OTHER_NAMES = (".ash.yaml", "ash.yml", ".config/ash.json", "toml/ash.yaml")

ALL_NAMES = TOML_NAMES + PYPROJECT_NAMES + CAPITAL_NAMES + OTHER_NAMES

#: The names the whole step is run on: a TOML name, a pyproject.toml at the top and in a
#: directory, a YAML name, and the TOML names in capitals.
STEP_NAMES = (".ashrc.toml", *PYPROJECT_NAMES, ".ash.yaml", *CAPITAL_NAMES)

#: What the first step wrote for every name before it wrote an empty file for a TOML
#: one. It is an empty mapping in YAML and JSON, and it is not a TOML document.
EMPTY_MAPPING = "{}\n"

#: What each reader raises for text that is not TOML: the module the class is in, and
#: its name. tomllib and tomli spell it TOMLDecodeError. toml spells it TomlDecodeError
#: and keeps it in toml.decoder. All three are ValueErrors.
DECODE_ERRORS = {
    "tomllib": ("tomllib", "TOMLDecodeError"),
    "tomli": ("tomli", "TOMLDecodeError"),
    "toml": ("toml.decoder", "TomlDecodeError"),
}


def _program() -> str:
    """The step's Python program, as the workflow hands it to the interpreter."""
    steps = [
        step
        for step in ga.load_workflow(SCAN_WORKFLOW).jobs["ash"].get("steps") or []
        if step.get("id") == STEP_ID
    ]
    assert len(steps) == 1, f"expected one step with id {STEP_ID}, found {len(steps)}"
    programs = HEREDOC.findall(steps[0]["run"])
    assert len(programs) == 1, f"expected one heredoc, found {len(programs)}"
    return programs[0] + "\n"


def _reader(name: str, used: list[str]) -> types.ModuleType:
    """A stand-in for a reader: it records its use and parses with ``tomllib``.

    Text that is not TOML raises the reader's own error class, spelled as that reader
    spells it (DECODE_ERRORS).
    """
    module_name, class_name = DECODE_ERRORS[name]
    decode_error = type(class_name, (ValueError,), {"__module__": module_name})
    module = types.ModuleType(name)

    def loads(text: str) -> dict:
        used.append(name)
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise decode_error(str(error)) from None

    module.loads = loads
    setattr(module, class_name, decode_error)
    return module


@dataclass
class Run:
    """What one run of the program did."""

    config: Path
    used: list[str]  # the readers that parsed, in order
    output: str  # what the program wrote to GITHUB_OUTPUT
    exit_code: int | None  # None when the program finished without exiting
    error: BaseException | None  # what ended the program when it did not exit itself
    stdout: str
    stderr: str


@pytest.fixture
def run_program(tmp_path, monkeypatch, capsys):
    """Run the step's program here, with only the named readers importable.

    ``name`` is the config's path under the test's directory. It may hold directories.
    """
    program = compile(_program(), "<config-ref-files>", "exec")

    def run(
        importable: tuple[str, ...], text: str = PLAIN, name: str = ".ashrc.toml"
    ) -> Run:
        used: list[str] = []
        config = tmp_path / name
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(text, encoding="utf-8")
        output = tmp_path / "github-output"
        environment = {
            "CONFIG_FILE": str(config),
            "CONFIG_COMMIT": "0" * 40,
            "CONFIG_REF": "refs/pull/1/merge",
            "DEST_ROOT": str(tmp_path / "copies"),
            "GITHUB_OUTPUT": str(output),
        }
        namespace = {"__name__": "config_ref_files"}
        exit_code = None
        error = None
        # The stand-ins, the environment and the excepthook the program installs
        # end with the run, so a later import in the same test finds the real modules.
        with monkeypatch.context() as patch:
            for reader in READERS:
                stand_in = _reader(reader, used) if reader in importable else None
                patch.setitem(sys.modules, reader, stand_in)
            for key, value in environment.items():
                patch.setenv(key, value)
            # The program installs an excepthook of its own; the interpreter's own
            # comes back when the context ends.
            patch.setattr(sys, "excepthook", sys.excepthook)
            try:
                exec(program, namespace)  # noqa: S102  # nosec B102
            except SystemExit as stop:
                exit_code = stop.code
            except KeyboardInterrupt:
                raise
            except BaseException as caught:
                # An error the program does not catch goes to the excepthook it
                # installed, and the interpreter exits with status 1.
                error = caught
                sys.excepthook(type(caught), caught, caught.__traceback__)
                exit_code = 1
        captured = capsys.readouterr()
        return Run(
            config=config,
            used=used,
            output=output.read_text(encoding="utf-8") if output.exists() else "",
            exit_code=exit_code,
            error=error,
            stdout=captured.out,
            stderr=captured.err,
        )

    return run


def _names_the_reader(reader: str, line: str, config: Path) -> bool:
    """Whether ``line`` names ``reader`` as a word of its own message.

    The config's own path and name are cut out first. They end in ``.toml``, and a dot
    is a word boundary, so they would read as the word ``toml`` in a message that never
    names that module.
    """
    message = line.replace(str(config), "").replace(config.name, "")
    return re.search(rf"\b{reader}\b", message) is not None


@pytest.mark.unit
class TestTheExtractionFindsTheProgram:
    def test_it_is_the_program_that_reads_the_config(self):
        tree = ast.parse(_program())
        functions = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
        assert {"fail", "fetch", "one_line"} <= functions, sorted(functions)


@pytest.mark.unit
class TestTheFirstReaderThatImportsParsesTheConfig:
    @pytest.mark.parametrize(
        "importable,expected",
        [
            pytest.param(("tomllib",), "tomllib", id="tomllib alone"),
            pytest.param(READERS, "tomllib", id="tomllib before the others"),
            pytest.param(("tomli",), "tomli", id="tomli alone, as in ASH v3.8.0"),
            pytest.param(("tomli", "toml"), "tomli", id="tomli before toml"),
            pytest.param(("toml",), "toml", id="toml alone, as in ASH v3.7.1"),
        ],
    )
    def test_the_config_is_read_with_the_first_of_them(
        self, run_program, importable, expected
    ):
        run = run_program(importable)
        assert run.exit_code is None, run
        assert run.used == [expected], run
        assert run.output == f"path={run.config}\n", run

    @pytest.mark.parametrize("reader", READERS)
    def test_what_the_reader_returns_is_what_the_step_goes_on_to_use(
        self, run_program, reader
    ):
        run = run_program((reader,), OUTSIDE)
        assert run.used == [reader], run
        assert run.exit_code == 1, run
        assert "scanners.bandit.options.config_file" in run.stdout, run


@pytest.mark.unit
class TestWithNoReaderTheStepRefusesInItsOwnWords:
    def test_the_refusal_names_all_three_readers(self, run_program):
        run = run_program(())
        assert run.exit_code == 1, run
        assert run.used == [], run
        assert run.output == "", run
        (line,) = run.stdout.splitlines()
        assert line.startswith("::error::"), run
        for reader in READERS:
            assert _names_the_reader(reader, line, run.config), (reader, line)

    def test_the_config_name_is_not_taken_for_the_toml_module(self, tmp_path):
        """Control: the check above fails for a message that never names ``toml``."""
        config = tmp_path / ".ashrc.toml"
        line = f"::error::None of tomllib or tomli can be imported ({config})."
        assert re.search(r"\btoml\b", line), "the path alone matches the word"
        assert _names_the_reader("tomllib", line, config)
        assert _names_the_reader("tomli", line, config)
        assert not _names_the_reader("toml", line, config)


@pytest.mark.unit
class TestAConfigTheReaderRejectsStopsTheStep:
    """Text that is not TOML ends the program with the reader's own error class.

    The program does not catch it. It goes to the excepthook the program installs,
    which prints the traceback, and the interpreter exits with status 1. The three
    readers name the class differently (DECODE_ERRORS), so a program that caught one
    spelling would miss the others.
    """

    @pytest.mark.parametrize("reader", READERS)
    def test_the_readers_own_error_ends_the_program(self, run_program, reader):
        module_name, class_name = DECODE_ERRORS[reader]
        run = run_program((reader,), EMPTY_MAPPING)
        assert run.used == [reader], run
        assert run.exit_code == 1, run
        assert run.output == "", run
        assert type(run.error).__name__ == class_name, run
        lines = run.stderr.splitlines()
        assert lines, run
        assert lines[-1].startswith(f"{module_name}.{class_name}: "), run


@pytest.mark.unit
class TestTheOldPlaceholderIsRefusedUnderATomlName:
    """Controls for the placeholder cases below: what they check can fail.

    ``{}`` is not a TOML document. The program stops on it under a TOML name, and so
    does ASH's loader, whatever the name's letter case or directory. A first step that
    went back to writing it would turn the placeholder cases red.
    """

    def test_the_program_stops_on_it(self, run_program):
        run = run_program(READERS, EMPTY_MAPPING, ".ashrc.toml")
        assert run.used == ["tomllib"], run
        assert run.exit_code == 1, run
        assert run.output == "", run

    @pytest.mark.parametrize("name", TOML_NAMES + PYPROJECT_NAMES + CAPITAL_NAMES)
    def test_ash_refuses_it(self, tmp_path, name):
        config = tmp_path / name
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(EMPTY_MAPPING, encoding="utf-8")
        with pytest.raises(ASHConfigSourceError):
            load_config_file(config)


@dataclass
class MissingConfig:
    """What the config-ref steps did for a config their ref does not have."""

    placeholder: Path  # what the first step wrote where the config would have been
    run: ga.StepRun  # the last step that ran: the one that reads the placeholder
    steps: dict[str, Any]  # each step's outcome, outputs and stdout, by step id
    repo: Repository  # whose workspace holds the checkout's own, hostile config


def _missing_at_its_ref(root: Path, name: str) -> MissingConfig:
    """Run the config-ref steps for `name`, which their ref lacks, under `defaults`."""
    root.mkdir()
    repo = Repository(root, base_files={})
    inputs = ga.call_inputs(
        {
            "with": {
                "config": name,
                "config-ref": repo.base_sha,
                "config-ref-missing": "defaults",
            }
        },
        ga.load_workflow(SCAN_WORKFLOW),
        ga.base_context(),
    )
    context = pull_request(repo.base_sha, fork=False)
    run, steps = run_config_ref_step(repo, context, inputs)
    assert run is not None, "no step reads the config from config-ref"
    fetch = steps["config-ref"]
    assert fetch["outcome"] == "success", run.describe()
    assert steps["config-ref-files"]["outcome"] == "success", run.describe()
    placeholder = Path(fetch["outputs"]["path"])
    assert placeholder.name == Path(name).name, (name, placeholder)
    return MissingConfig(placeholder, run, steps, repo)


@pytest.mark.integration
@NEEDS_BASH_AND_GIT
class TestAConfigItsRefLacksIsReplacedByAnEmptyConfigOfItsOwnFormat:
    """The file written for the missing config is empty in the format its name says."""

    @pytest.mark.parametrize("name", TOML_NAMES + PYPROJECT_NAMES + CAPITAL_NAMES)
    def test_the_programs_toml_branch_reads_it(self, tmp_path, run_program, name):
        missing = _missing_at_its_ref(tmp_path / "steps", name)
        text = missing.placeholder.read_text(encoding="utf-8")
        run = run_program(READERS, text, name)
        assert run.exit_code is None, run
        assert run.used == ["tomllib"], run
        assert run.output == f"path={run.config}\n", run

    @pytest.mark.parametrize("name", STEP_NAMES)
    def test_the_step_that_runs_the_program_accepts_it(self, tmp_path, name):
        missing = _missing_at_its_ref(tmp_path / "steps", name)
        assert missing.run.proc.returncode == 0, missing.run.describe()
        files = missing.steps["config-ref-files"]
        assert files["outcome"] == "success", files
        assert files["outputs"]["path"] == str(missing.placeholder), files
        warned = missing.steps["config-ref"]["stdout"]
        assert "::warning::" in warned and "default config" in warned, warned

    @pytest.mark.parametrize("name", ALL_NAMES)
    def test_ash_loads_it_as_an_empty_config(self, tmp_path, name):
        missing = _missing_at_its_ref(tmp_path / "steps", name)
        empty = tmp_path / "empty.yaml"
        empty.write_text(EMPTY_MAPPING, encoding="utf-8")
        loaded, loaded_config = load_config_file(missing.placeholder)
        expected, expected_config = load_config_file(empty)
        assert loaded.data == expected.data, missing.placeholder.read_text()
        # What ASH builds from the document is what a YAML `{}` builds: the defaults.
        assert loaded_config.model_dump() == expected_config.model_dump(), (
            missing.placeholder.read_text()
        )
        if name in OTHER_NAMES:
            assert missing.placeholder.read_text(encoding="utf-8").strip() == "{}"

    @pytest.mark.parametrize("name", ALL_NAMES)
    def test_resolving_it_does_not_fall_back_to_the_checkouts_config(
        self, tmp_path, name
    ):
        """An empty file named as the config is that config; ASH discovers nothing.

        The scan resolves its config in resolve_scan_config, which calls
        resolve_config(config_path=..., source_dir=...). A named config_path skips
        discovery (resolve_config discovers only when config_path is None) and loads
        through load_config_file_for_run into load_config_file, the call the test
        above makes. So the placeholder is resolved here as the scan resolves it, in
        the workspace whose own `.ash.yaml` names the project "checkout" and ignores
        every path. Were an empty file read as no config, ASH would discover that
        file, and the required check would scan with the pull request's own config.
        """
        missing = _missing_at_its_ref(tmp_path / "steps", name)
        workspace = missing.repo.sandbox.workspace
        # Control: with no config named, discovery in this workspace finds the
        # checkout's own, so a fall back to discovery would show below.
        discovered = discover_config_source(workspace).selected
        assert discovered is not None and discovered.path.name == CONFIG_PATH
        empty = tmp_path / "empty.yaml"
        empty.write_text("{}\n", encoding="utf-8")
        resolved = resolve_config(config_path=missing.placeholder, source_dir=workspace)
        expected = resolve_config(config_path=empty, source_dir=workspace)
        assert resolved.project_name != "checkout", (
            "the placeholder was read as no config and ASH discovered the checkout's"
        )
        assert resolved.project_name == expected.project_name
        # A TOML name other than a pyproject.toml gets a zero-byte file: the shape
        # under test, since an empty file is the one a loader might take for no config.
        lowered = Path(name).name.lower()
        if lowered.endswith(".toml") and lowered != "pyproject.toml":
            assert missing.placeholder.stat().st_size == 0, name
