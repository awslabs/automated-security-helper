"""One row per scanner output format ASH reads, and how a document reaches its reader.

A row names the start fixture (a report a real tool wrote, or an authored one where
none was captured), the adapter that feeds a document to that scanner's own reading
entry point with the tool's run stubbed, and what the reader does with bytes that
are not valid UTF-8. No adapter starts a process, touches the network or runs a
tool: the scanner is the real class over a scratch directory, its dependency check
is answered, and its run of the tool is a stub that returns the exit code of a tool
that wrote the file (or the stdout) the adapter holds.

The findings of a SARIF format are identified by a GUID planted in each result's
``correlationGuid`` and by the same value under the property :data:`MARK`, so a
case that breaks one reads the other. The fixture is cut to :data:`MAX_RESULTS`
results and padded to :data:`MIN_RESULTS` by copies, each with its own identity, so
that the result a case breaks has others on both sides of it.

A reader that makes one document per unit (a template, a batch, an argv chunk) is
given the mutated document as one unit and a clean one as the other, so that what a
refusal of the unit costs the rest of the scan is read as well.
"""

from __future__ import annotations

import copy
import functools
import importlib
import json
import os
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from automated_security_helper.utils.config_trust import record_provenance
from tests.unit.base.scanner_support import is_resource_run
from tests.unit.data_loss.scanner_outputs.catalog import NOT_YET
from tests.unit.data_loss.scanner_outputs.mutations import (
    MARK,
    MAX_RESULTS,
    MIN_RESULTS,
    Case,
    Outcome,
    Trial,
)

# The forward references the plugin context's model holds are resolved before a
# context is built from it.
AshConfig.model_rebuild()

#: ``tests/test_data``, where every start fixture lives.
TEST_DATA = Path(__file__).resolve().parents[3] / "test_data"

#: How a format's adapter takes one document: the work directory (fresh and empty),
#: the bytes of the mutated document, and the bytes of the clean documents of the
#: other units a per-template reader reads beside it.
Reader = Callable[[Path, bytes, "list[bytes]"], Outcome]

BUILTIN = "automated_security_helper.plugin_modules.ash_builtin.scanners"


@dataclass(frozen=True)
class Format:
    """One scanner output format."""

    id: str
    scanner: str
    what: str
    #: Under ``tests/test_data``.
    fixture: str
    read: Reader
    #: ``tolerant`` where the reader takes the file's bytes and decodes them
    #: itself, ``replaced`` where the subprocess layer has already replaced the
    #: bytes that are not UTF-8 with a replacement character, ``resolved`` where the
    #: reader also resolves the report's base id table itself, before the ingest
    #: step, and drops it (ferret-scan's).
    reading: str = "tolerant"
    #: Words the refusal of this format's report must carry.
    refusal: str = "not SARIF ASH can read"
    #: The words of the refusal of one mutated document, for a reader whose words
    #: depend on what the document holds. Without it, ``refusal``.
    refusal_of: Optional[Callable[[dict[str, Any]], str]] = None
    #: What a reader that makes one document per unit puts before a pointer, when
    #: the adapter does not work it out.
    scope: str = ""
    #: How many clean documents a per-template reader reads beside the mutated one.
    others: int = 0
    #: Makes the start document name what the reader looks for (the template a
    #: result is about); called with the document and the unit's salt.
    prepare: Optional[Callable[[dict[str, Any], int], None]] = None

    @property
    def label(self) -> str:
        return f"{self.id}-{self.scanner}"

    def refusal_for(self, document: dict[str, Any]) -> str:
        """The words the refusal of *document*, as mutated, must carry."""
        if self.refusal_of is not None:
            return self.refusal_of(document)
        return self.refusal


# --------------------------------------------------------------------------- #
# Start documents
# --------------------------------------------------------------------------- #


@functools.cache
def _fixture_text(path: str) -> str:
    return (TEST_DATA / path).read_text(encoding="utf-8")


def identity(index: int, salt: int = 0) -> str:
    """A GUID of the form the model accepts, one for each result of each unit."""
    return f"{index:08x}-{salt:04x}-4000-8000-000000000000"


def start_document(fmt: Format, salt: int = 0) -> tuple[dict[str, Any], list[str]]:
    """A fresh copy of the format's start document with every result marked, and the
    identities of its results."""
    document = json.loads(_fixture_text(fmt.fixture))
    results = document["runs"][0]["results"]
    del results[MAX_RESULTS:]
    while len(results) < MIN_RESULTS:
        padded = copy.deepcopy(results[0])
        message = padded.get("message")
        if isinstance(message, dict) and isinstance(message.get("text"), str):
            # Distinct text, so no reader that folds identical findings into one
            # takes a padded copy for the finding it copies.
            message["text"] = f"{message['text']} (copy {len(results)})"
        results.append(padded)
    ids = []
    for index, result in enumerate(results):
        ids.append(identity(index, salt))
        result["correlationGuid"] = ids[-1]
        properties = result.get("properties")
        if not isinstance(properties, dict):
            properties = result["properties"] = {}
        properties[MARK] = ids[-1]
    if fmt.prepare is not None:
        fmt.prepare(document, salt)
    return document, ids


def run_case(
    fmt: Format,
    case: Case,
    work: Callable[[], Path],
    *,
    k: Optional[int] = None,
) -> Trial:
    """Mutate the format's start document by *case* and read it through the
    format's own entry point.

    *work* makes a fresh empty directory each time it is called. *k* is the result
    the case breaks; the default is the one in the middle.
    """
    document, ids = start_document(fmt)
    k = len(ids) // 2 if k is None else k
    pointer = case.build(document, k)
    beside = [start_document(fmt, salt) for salt in range(1, fmt.others + 1)]
    other_ids = [found for _, mine in beside for found in mine]
    outcome = fmt.read(
        work(),
        case.to_bytes(document),
        [json.dumps(other).encode("utf-8") for other, _ in beside],
    )
    return Trial(
        case=case,
        document=document,
        k=k,
        pointer=pointer,
        ids=ids,
        others=sorted(other_ids),
        scope=outcome.extra.get("scope", fmt.scope),
        reading=fmt.reading,
        outcome=outcome,
    )


def read_unmutated(fmt: Format, work: Callable[[], Path]) -> tuple[list[str], Outcome]:
    """The start document read as it is, with the clean documents of the other units
    beside it: the identities of every finding the read owes, and what it gave."""
    document, ids = start_document(fmt)
    beside = [start_document(fmt, salt) for salt in range(1, fmt.others + 1)]
    outcome = fmt.read(
        work(),
        json.dumps(document).encode("utf-8"),
        [json.dumps(other).encode("utf-8") for other, _ in beside],
    )
    return ids + [found for _, mine in beside for found in mine], outcome


def grid(
    formats: Iterable[Format],
    cases: Iterable[Case],
    kinds: set[str],
    *,
    expected_failure: bool = False,
) -> list[Any]:
    """Every (format, case) whose outcome is one of *kinds*, as test parameters."""
    params = []
    for fmt in formats:
        for case in cases:
            if case.expect_for(fmt.reading).kind in kinds:
                marks = [NOT_YET] if expected_failure else []
                params.append(
                    pytest.param(fmt, case, id=f"{fmt.label}-{case.id}", marks=marks)
                )
    return params


# --------------------------------------------------------------------------- #
# What every adapter builds
# --------------------------------------------------------------------------- #


def load(module: str, name: str) -> Any:
    """*name* from *module*, imported when a format is first read so that one
    scanner's import cannot fail the collection of every other."""
    return getattr(importlib.import_module(module), name)


def _decoded(data: bytes) -> str:
    """What the subprocess layer hands a scanner of a tool's stdout: the bytes that
    are not UTF-8 are replacement characters by then."""
    return data.decode("utf-8", errors="replace")


def _context(work: Path) -> PluginContext:
    """A context over three empty sibling directories of *work*; the source holds
    one small file for a scan that needs something to read."""
    source, output, scratch = work / "src", work / "out", work / "work"
    for directory in (source, output, scratch):
        directory.mkdir(parents=True)
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=scratch,
        config=get_default_config(),
    )


def _trusted_context(source: Path, output: Path, scratch: Path) -> PluginContext:
    """A context over *source* whose configuration records where it came from, as the
    scanners of templates read it."""
    config = get_default_config()
    record_provenance(config, in_tree=[], trusted=AshConfig(), config_overrides=[])
    return PluginContext(
        source_dir=source, output_dir=output, work_dir=scratch, config=config
    )


def _record(scanner: Any) -> Optional[dict[str, Any]]:
    """What the scanner says its read repaired; a branch without the repair step
    has no such record."""
    return getattr(scanner, "output_ingest_record", None)


def _outcome_of(report: Any, scanner: Any) -> Outcome:
    assert isinstance(report, SarifReport), f"the scan returned {report!r}"
    dump = report.model_dump(mode="json", by_alias=True, exclude_none=True)
    return Outcome(report=dump, record=_record(scanner))


def _refused(error: BaseException, scanner: Any) -> Outcome:
    return Outcome(report=None, refused=True, error=str(error), record=_record(scanner))


def _unit_outcome(report: Any, scanner: Any) -> Outcome:
    """The outcome of a scan whose units fail one by one: refused when a unit was
    recorded as one the tool never evaluated, and then the scan's own error lines
    are the refusal's words."""
    outcome = _outcome_of(report, scanner)
    outcome.refused = scanner.targets_failed >= 1
    outcome.error = "\n".join(str(line) for line in scanner.errors)
    outcome.extra["unevaluated"] = list(scanner.unevaluated_targets)
    return outcome


# --------------------------------------------------------------------------- #
# The template's own scan(): nine scanners share it
# --------------------------------------------------------------------------- #


def scan_through_the_template(
    scanner_class: Any,
    config_class: Any,
    work: Path,
    data: bytes,
    side: Optional[dict[str, bytes]] = None,
    files: Optional[dict[str, str]] = None,
) -> Outcome:
    """Run the real scanner's template ``scan()`` over a results file holding *data*.

    The tool's own run, its dependency check, the directory its command would run
    in and the scanner's post-processing of a report that has been read are
    answered or left out; the scanner's own ``_read_results_file`` and the
    template's reading and validation of the document are what run. *side* is
    files the tool wrote beside the results file (checkov's JSON report), by name.
    *files* is what the scanner looks for in the source before it starts the tool
    (zizmor audits workflows and does nothing for a source without one), by path.
    """
    context = _context(work)
    for name, text in (files or {}).items():
        staged = context.source_dir / name
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_text(text, encoding="utf-8")
    scanner = scanner_class(context=context, config=config_class())
    results = work / "results" / "source" / "tool.sarif"
    results.parent.mkdir(parents=True)
    results.write_bytes(data)
    for name, content in (side or {}).items():
        (results.parent / name).write_bytes(content)
    scanner.dependencies_satisfied = True
    answer = {"returncode": 0, "stdout": "", "stderr": ""}
    stubs: dict[str, dict[str, Any]] = {
        "_pre_scan": {"return_value": True},
        "_execute_scan": {"return_value": (["tool"], results, None)},
        "_run_subprocess": {"return_value": answer},
        "_subprocess_cwd": {"return_value": None},
        "_post_process_sarif": {"side_effect": lambda report, args, target: report},
    }
    with ExitStack() as stack:
        for name, how in stubs.items():
            stack.enter_context(patch.object(scanner, name, **how))
        try:
            report = scanner.scan(target=context.source_dir, target_type="source")
        except ScannerError as error:
            return _refused(error, scanner)
    return _outcome_of(report, scanner)


def through_the_template(
    module: str,
    scanner: str,
    config: str,
    files: Optional[dict[str, str]] = None,
) -> Reader:
    """The adapter of a scanner that reads its report through the template."""

    def read(work: Path, data: bytes, others: list[bytes]) -> Outcome:
        return scan_through_the_template(
            load(module, scanner), load(module, config), work, data, files=files
        )

    return read


# --------------------------------------------------------------------------- #
# Scanners of templates: one document per template, batch or argv chunk
# --------------------------------------------------------------------------- #

_TEMPLATE = "Resources:\n  Q:\n    Type: AWS::SQS::Queue\n"
_ROLE_TEMPLATE = (
    "Resources:\n  MyRole:\n    Type: AWS::IAM::Role\n"
    "    Properties:\n      RoleName: placeholder-role\n"
)
_QUEUE_TEMPLATE = (
    "Resources:\n  MyQueue:\n    Type: AWS::SQS::Queue\n"
    "    Properties:\n      QueueName: placeholder-queue\n"
)


def _name_every_result_for(uri: str) -> Callable[[dict[str, Any], int], None]:
    """Make every result of the start document sit on the file *uri*."""

    def prepare(document: dict[str, Any], salt: int) -> None:
        for result in document["runs"][0]["results"]:
            for location in result.get("locations") or []:
                physical = location.get("physicalLocation")
                if isinstance(physical, dict):
                    physical["artifactLocation"] = {"uri": uri}

    return prepare


def _name_results_for_the_templates(document: dict[str, Any], salt: int) -> None:
    _name_every_result_for("role.yaml" if salt == 0 else "queue.yaml")(document, salt)


def read_cfn_guard(work: Path, data: bytes, others: list[bytes]) -> Outcome:
    """cfn-guard writes one SARIF document per template on stdout."""
    from automated_security_helper.utils.cfn_template_discovery import (
        TemplateDiscovery,
    )

    module = importlib.import_module(f"{BUILTIN}.cfn_guard_scanner")
    source = work / "src"
    source.mkdir()
    names = ["one.yaml", "two.yaml"][: 1 + len(others)]
    for name in names:
        (source / name).write_text(_TEMPLATE, encoding="utf-8")
    output = source / ".ash" / "ash_output"
    scanner = module.CfnGuardScanner(
        context=_trusted_context(source, output, output / "converted"),
        config=module.CfnGuardScannerConfig(
            enabled=True, options=module.CfnGuardScannerConfigOptions()
        ),
    )
    found = TemplateDiscovery(templates=[source / name for name in names])
    answers = [_decoded(data), *(_decoded(other) for other in others)]

    def run(self_: Any, **kwargs: Any) -> dict[str, Any]:
        return {"returncode": 19, "stdout": answers.pop(0), "stderr": ""}

    with ExitStack() as stack:
        stack.enter_context(
            patch.object(module.CfnGuardScanner, "_selected_rules", return_value=[])
        )
        stack.enter_context(
            patch.object(
                module.CfnGuardScanner,
                "validate_plugin_dependencies",
                return_value=True,
            )
        )
        stack.enter_context(
            patch.object(module, "discover_templates", return_value=found)
        )
        stack.enter_context(
            patch.object(
                module.CfnGuardScanner,
                "_run_subprocess",
                autospec=True,
                side_effect=run,
            )
        )
        try:
            report = scanner.scan(target=source, target_type="source")
        except ScannerError as error:
            return _refused(error, scanner)
    return _unit_outcome(report, scanner)


def read_cfn_lint(work: Path, data: bytes, others: list[bytes]) -> Outcome:
    """cfn-lint writes one SARIF file for a batch of templates; the document is the
    batch of the one template there is."""
    return read_cfn_lint_beside(b"[]")(work, data, others)


def read_cfn_lint_beside(side: bytes) -> Reader:
    """The adapter of cfn-lint when the second run, the one that writes the JSON
    report the resources come from, writes *side*. The outcome carries the reasons the
    scanner gave for skipping that report (``side_warnings``)."""

    def read(work: Path, data: bytes, others: list[bytes]) -> Outcome:
        module = importlib.import_module(f"{BUILTIN}.cfn_lint_scanner")
        repo = work / "repo"
        repo.mkdir()
        (repo / "a.yaml").write_text(_TEMPLATE, encoding="utf-8")
        output = repo / ".ash" / "ash_output"
        scanner = module.CfnLintScanner(
            context=_trusted_context(repo, output, output / "converted"),
            config=module.CfnLintScannerConfig(
                enabled=True, options=module.CfnLintScannerConfigOptions()
            ),
        )

        def fake(command: list[str], **kwargs: Any) -> dict[str, Any]:
            target = next(
                arg.split("=", 1)[1]
                for arg in command
                if arg.startswith("--output-file=")
            )
            if is_resource_run(command):
                Path(target).write_bytes(side)
            else:
                Path(target).write_bytes(data)
            return {"stdout": "", "stderr": "", "returncode": 4}

        with ExitStack() as stack:
            stack.enter_context(
                patch.object(
                    module.CfnLintScanner,
                    "validate_plugin_dependencies",
                    return_value=True,
                )
            )
            stack.enter_context(
                patch.object(module.CfnLintScanner, "_run_subprocess", side_effect=fake)
            )
            try:
                report = scanner.scan(target=repo, target_type="source")
            except ScannerError as error:
                return _refused(error, scanner)
        outcome = _unit_outcome(report, scanner)
        outcome.extra["side_warnings"] = sorted(scanner._side_report_warnings)
        return outcome

    return read


def read_cfn_nag(work: Path, data: bytes, others: list[bytes]) -> Outcome:
    """cfn-nag writes one SARIF document per template on stdout. The tool is run once
    for each template, in the order the scanner takes them, and each run answers the
    next of the documents held: the mutated one is the first template's."""
    module = importlib.import_module(f"{BUILTIN}.cfn_nag_scanner")
    context = _context(work)
    scanner = module.CfnNagScanner(context=context, config=module.CfnNagScannerConfig())
    (context.work_dir / "role.yaml").write_text(_ROLE_TEMPLATE, encoding="utf-8")
    answers = [_decoded(data)]
    if others:
        (context.work_dir / "queue.yaml").write_text(_QUEUE_TEMPLATE, encoding="utf-8")
        answers.append(_decoded(others[0]))

    def run(self_: Any, **kwargs: Any) -> dict[str, Any]:
        text = answers.pop(0) if answers else ""
        return {"stdout": text, "stderr": "", "returncode": 0}

    with ExitStack() as stack:
        stack.enter_context(
            patch.object(
                module.CfnNagScanner,
                "validate_plugin_dependencies",
                autospec=True,
                return_value=True,
            )
        )
        stack.enter_context(
            patch.object(
                module.CfnNagScanner, "_run_subprocess", autospec=True, side_effect=run
            )
        )
        try:
            report = scanner.scan(target=context.work_dir, target_type="converted")
        except ScannerError as error:
            return _refused(error, scanner)
    return _unit_outcome(report, scanner)


def read_hadolint(work: Path, data: bytes, others: list[bytes]) -> Outcome:
    """hadolint writes one SARIF document per argv chunk on stdout; each Dockerfile
    is a chunk of its own."""
    module = importlib.import_module(
        "automated_security_helper.plugin_modules.ash_hadolint_plugins.hadolint_scanner"
    )
    source = work / "src"
    (source / "services").mkdir(parents=True)
    (source / "Dockerfile").write_text("FROM ubuntu:latest\n", encoding="utf-8")
    if others:
        (source / "services" / "api.Dockerfile").write_text(
            "FROM python:3.12\n", encoding="utf-8"
        )
    output = work / "out"
    scanner = module.HadolintScanner(
        context=_trusted_context(source, output, output / "converted"),
        config=module.HadolintScannerConfig(
            enabled=True, options=module.HadolintScannerConfigOptions()
        ),
    )
    pending = [_decoded(data), *(_decoded(other) for other in others)]

    def run(command: list[str], results_dir=None, env=None, timeout=None, **kwargs):
        scanner.exit_code = 0
        fmt = command[command.index("--format") + 1]
        stdout = pending.pop(0) if fmt == "sarif" else "[]"
        return {"returncode": 0, "stdout": stdout, "stderr": ""}

    with ExitStack() as stack:
        stack.enter_context(
            patch.object(module, "find_executable", lambda name: f"/fake/bin/{name}")
        )
        stack.enter_context(patch.object(scanner, "_run_subprocess", run))
        stack.enter_context(
            patch.object(
                module, "_argv_chunks", lambda base, paths: [[p] for p in paths]
            )
        )
        try:
            report = scanner.scan(target=source, target_type="source")
        except ScannerError as error:
            return _refused(error, scanner)
    return _unit_outcome(report, scanner)


# --------------------------------------------------------------------------- #
# Scanners that read their own SARIF file: the report is the unit
# --------------------------------------------------------------------------- #

_FERRET = "automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner"
_SNYK = "automated_security_helper.plugin_modules.ash_snyk_plugins.snyk_code_scanner"
_TRIVY_REPO = (
    "automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner"
)


def read_ferret(work: Path, data: bytes, others: list[bytes]) -> Outcome:
    module = importlib.import_module(_FERRET)
    context = MagicMock(spec=PluginContext)
    context.source_dir = work / "source"
    context.output_dir = work / "output"
    context.work_dir = work / "work"
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir()
    context.global_ignore_paths = []
    (context.source_dir / "a.txt").write_text("hello\n", encoding="utf-8")
    scanner = module.FerretScanScanner(
        context=context,
        config=module.FerretScannerConfig(options=module.FerretScannerConfigOptions()),
    )
    scanner.dependencies_satisfied = True

    def run(command: list[str], results_dir: Any, **kwargs: Any) -> dict[str, Any]:
        Path(results_dir, "ferret-scan.sarif").write_bytes(data)
        return {"stdout": "", "stderr": "", "returncode": 0}

    with ExitStack() as stack:
        stack.enter_context(patch.object(scanner, "_pre_scan", return_value=True))
        stack.enter_context(patch.object(scanner, "_post_scan"))
        stack.enter_context(patch.object(scanner, "_run_subprocess", side_effect=run))
        stack.enter_context(patch.object(scanner, "_plugin_log"))
        try:
            report = scanner.scan(target=context.source_dir, target_type="source")
        except ScannerError as error:
            return _refused(error, scanner)
    return _outcome_of(report, scanner)


def read_snyk_code_exiting(exit_code: int) -> Reader:
    """The adapter of snyk-code when the tool exits with *exit_code*: 1 is "found
    issues", the exit of every run whose report is read, and 0 is "found nothing"."""

    def read(work: Path, data: bytes, others: list[bytes]) -> Outcome:
        module = importlib.import_module(_SNYK)
        context = _context(work)
        (context.source_dir / "app.js").write_text(
            "const token = 'placeholder';\n", encoding="utf-8"
        )
        binary = work / "bin" / "snyk"
        binary.parent.mkdir()
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        scanner = module.SnykCodeScanner(
            context=context, config=module.SnykCodeScannerConfig()
        )

        def run(self_: Any, command: list[str], **kwargs: Any) -> dict[str, Any]:
            destination = next(
                arg.split("=", 1)[1]
                for arg in command
                if arg.startswith("--sarif-file-output=")
            )
            Path(destination).write_bytes(data)
            self_.exit_code = max(self_.exit_code or 0, exit_code)
            return {"stdout": "", "stderr": "", "returncode": exit_code}

        with ExitStack() as stack:
            stack.enter_context(
                patch.object(module, "find_executable", lambda name: str(binary))
            )
            stack.enter_context(
                patch.dict(os.environ, {"SNYK_TOKEN": "placeholder-token"})
            )
            stack.enter_context(
                patch.object(
                    module.SnykCodeScanner,
                    "_run_subprocess",
                    autospec=True,
                    side_effect=run,
                )
            )
            try:
                report = scanner.scan(target=context.source_dir, target_type="source")
            except ScannerError as error:
                return _refused(error, scanner)
        return _outcome_of(report, scanner)

    return read


read_snyk_code = read_snyk_code_exiting(1)


def snyk_code_refusal_words(document: dict[str, Any]) -> str:
    """The words snyk-code's refusal of *document* carries when the tool exits 1.

    Its reader counts the results of the report first: at exit 1, a report in which
    it counts none (no run that is an object holding a list of results, no result
    that is an object) is refused as one that holds none, before the ingest step
    reads it. A report with a result it can count and a part it cannot repair is
    refused by the ingest step."""
    runs = document.get("runs")
    countable = isinstance(runs, list) and any(
        isinstance(run, dict)
        and isinstance(run.get("results"), list)
        and any(isinstance(result, dict) for result in run["results"])
        for run in runs
    )
    return "not SARIF ASH can read" if countable else "holds no results"


def read_trivy_repo(work: Path, data: bytes, others: list[bytes]) -> Outcome:
    module = importlib.import_module(_TRIVY_REPO)
    context = _context(work)
    (context.source_dir / "requirements.txt").write_text("requests==2.19.0\n")
    scanner = module.TrivyRepoScanner(
        context=context,
        config=module.TrivyRepoScannerConfig(
            options=module.TrivyRepoScannerConfigOptions(ignore_unfixed=False)
        ),
    )
    scanner.dependencies_satisfied = True

    def run(command: list[str], results_dir=None, env=None, timeout=None, **kwargs):
        target = Path(command[command.index("--output") + 1])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return {"returncode": 0}

    def ended(target=None, target_type=None, **kwargs: Any) -> None:
        scanner.end_time = datetime.now(timezone.utc)

    def untouched(report: Any, *args: Any) -> Any:
        """What the scanner does to a report it has read is not what is tested."""
        return report

    with ExitStack() as stack:
        # The environment as it was comes back when the read ends; the variables
        # that change what trivy is asked to do are out of it meanwhile.
        stack.enter_context(patch.dict(os.environ))
        for name in (
            "ASH_OFFLINE",
            "TRIVY_CONFIG",
            "TRIVY_IGNOREFILE",
            "TRIVY_SECRET_CONFIG",
        ):
            os.environ.pop(name, None)
        stack.enter_context(patch.object(scanner, "_pre_scan", return_value=True))
        stack.enter_context(patch.object(scanner, "_post_scan", side_effect=ended))
        stack.enter_context(patch.object(scanner, "_run_subprocess", side_effect=run))
        for name in (
            "_attach_package_identity",
            "_attach_misconfig_resources",
            "_attach_trivy_severity",
        ):
            stack.enter_context(patch.object(scanner, name, side_effect=untouched))
        try:
            report = scanner.scan(target=Path(context.source_dir), target_type="source")
        except ScannerError as error:
            return _refused(error, scanner)
    return _outcome_of(report, scanner)


# --------------------------------------------------------------------------- #
# The rows
# --------------------------------------------------------------------------- #


#: A workflow, for the scanner that has nothing to audit in a source without one.
_WORKFLOW = (
    "name: ci\n"
    "on: push\n"
    "jobs:\n"
    "  build:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - run: echo suite\n"
)


def _base_path(
    fid: str,
    scanner: str,
    fixture: str,
    module: str,
    cls: str,
    files: Optional[dict[str, str]] = None,
    **more: Any,
) -> Format:
    return Format(
        id=fid,
        scanner=scanner,
        what=f"{scanner} SARIF file, read through the template",
        fixture=fixture,
        read=through_the_template(module, cls, f"{cls}Config", files),
        **more,
    )


BASE_PATH_FORMATS: tuple[Format, ...] = (
    _base_path(
        "F01",
        "bandit",
        "scanners/bandit/captured/bandit-1.9.4-m0.sarif",
        f"{BUILTIN}.bandit_scanner",
        "BanditScanner",
    ),
    _base_path(
        "F02",
        "checkov",
        "scanners/checkov/captured/checkov-3.4.6-insecure-s3.sarif",
        f"{BUILTIN}.checkov_scanner",
        "CheckovScanner",
    ),
    _base_path(
        "F04",
        "gitleaks",
        "scanners/gitleaks/gitleaks-8.30.1.sarif",
        f"{BUILTIN}.gitleaks_scanner",
        "GitleaksScanner",
    ),
    _base_path(
        "F06",
        "betterleaks",
        "scanners/betterleaks/captured/positive.sarif",
        "automated_security_helper.plugin_modules.ash_betterleaks_plugins"
        ".betterleaks_scanner",
        "BetterleaksScanner",
    ),
    _base_path(
        "F07",
        "grype",
        "scanners/grype/captured/grype-0.122.1-from-syft-sbom.sarif",
        f"{BUILTIN}.grype_scanner",
        "GrypeScanner",
    ),
    _base_path(
        "F08",
        "semgrep",
        "scanners/semgrep/captured/semgrep-1.187.0-m0.sarif",
        f"{BUILTIN}.semgrep_scanner",
        "SemgrepScanner",
    ),
    _base_path(
        "F09",
        "opengrep",
        "scanners/opengrep/captured/opengrep-2.0.0-m0.sarif",
        f"{BUILTIN}.opengrep_scanner",
        "OpengrepScanner",
    ),
    _base_path(
        "F10",
        "trivy",
        "scanners/trivy/captured/trivy-0.76.2-misconfig-terraform.sarif",
        f"{BUILTIN}.trivy_scanner",
        "TrivyScanner",
    ),
    _base_path(
        "F12",
        "zizmor",
        "scanners/zizmor/zizmor-1.30.1.sarif",
        f"{BUILTIN}.zizmor_scanner",
        "ZizmorScanner",
        files={".github/workflows/ci.yml": _WORKFLOW},
    ),
)

#: A scan that reads one document per template, batch or chunk: a document the
#: reader cannot read costs that unit, recorded as one the tool never evaluated.
TEMPLATE_FORMATS: tuple[Format, ...] = (
    Format(
        id="F14",
        scanner="cfn-guard",
        what="cfn-guard SARIF on stdout, one document per template",
        fixture="scanners/cfn_lint_guard/captured/cfn-guard-3.3.0-wa-Security-Pillar-insecure.sarif",
        read=read_cfn_guard,
        reading="replaced",
        refusal="not valid SARIF",
        scope="template 1: ",
        others=1,
    ),
    Format(
        id="F15",
        scanner="cfn-lint",
        what="cfn-lint SARIF batch file",
        fixture="scanners/cfn_lint_guard/captured/cfn-lint-1.57.1-insecure.sarif",
        read=read_cfn_lint,
        refusal="not valid SARIF",
        scope="batch 1: ",
        prepare=_name_every_result_for("a.yaml"),
    ),
    Format(
        id="F17",
        scanner="cfn-nag",
        what="cfn-nag SARIF on stdout, one document per template",
        fixture="scanners/cfn_nag/captured/cfn_nag-0.8.10-two-buckets.sarif",
        read=read_cfn_nag,
        reading="replaced",
        refusal="validation error",
        scope="template 1: ",
        others=1,
        prepare=_name_results_for_the_templates,
    ),
    Format(
        id="F29",
        scanner="hadolint",
        what="hadolint SARIF on stdout, one document per argv chunk",
        fixture="scanners/hadolint/captured/positive.sarif",
        read=read_hadolint,
        reading="replaced",
        refusal="its report could not be read",
        scope="chunk 1: ",
        others=1,
    ),
)

#: Scanners that read the SARIF file themselves; the report is the unit.
ALPHA_FORMATS: tuple[Format, ...] = (
    Format(
        id="F26",
        scanner="ferret",
        what="ferret-scan SARIF file",
        fixture="scanners/ferret-scan/captured/ferret-scan-2.5.3-sample-txt.sarif",
        read=read_ferret,
        reading="resolved",
    ),
    Format(
        id="F31",
        scanner="snyk-code",
        what="snyk-code SARIF file",
        fixture="scanners/snyk/authored/snyk-code-shape.sarif",
        read=read_snyk_code,
        refusal_of=snyk_code_refusal_words,
    ),
    Format(
        id="F32",
        scanner="trivy-repo",
        what="trivy-repo SARIF file",
        fixture="scanners/trivy/trivy-0.69.3.all.sarif",
        read=read_trivy_repo,
    ),
)

#: The formats read through the template's own ``scan()``, the shared SARIF path.
FORMATS: tuple[Format, ...] = BASE_PATH_FORMATS + TEMPLATE_FORMATS + ALPHA_FORMATS
