"""A results reader lets go of the copy it parses for its own checks.

The readers that validate a results file's text in JSON mode first parse the
text with Python's json: a key written twice refuses the read, and the top-level
keys the model does not read are named. The model then builds itself from the
text, so the parsed copy has no use while it does. Kept alive, it is a second
object graph the size of the file, and every full garbage collection that runs
while the model is built walks it: on a results file of 20,000 findings that
added about 0.4 seconds to a read.

Each reader below reads a valid file. The parse its check makes is watched
through a weak reference, and the model's JSON validation records whether that
copy is still alive when it starts. A control keeps a copy alive on purpose and
shows that the watch sees it.
"""

import importlib
import json
import logging
import weakref

import pytest
from typer.testing import CliRunner

from automated_security_helper.models import asharp_model
from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.unit.data_loss.dl_kit.dl_mutations import json_text
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    RESULTS_NAME,
    RULES,
    rule_ids,
    valid_results_document,
    write_results,
)

pytestmark = pytest.mark.unit


class _WatchedCopy(dict):
    """A parsed copy a weak reference can follow, which a plain dict cannot."""


class _Watch:
    """Hands back each parse *module*'s ``results_document`` makes as a watched
    copy, and records, at every JSON validation of the results model, whether
    each copy watched so far is alive and which rules the model holds."""

    def __init__(self, monkeypatch, module):
        self.copies = []
        self.validations = []
        parse = asharp_model.results_document
        validate = AshAggregatedResults.model_validate_json

        def watched_parse(text):
            parsed = parse(text)
            if isinstance(parsed, dict):
                parsed = _WatchedCopy(parsed)
                self.copies.append(weakref.ref(parsed))
            return parsed

        def recorded_validation(cls, json_data, **kwargs):
            alive = [ref() is not None for ref in self.copies]
            model = validate(json_data, **kwargs)
            self.validations.append((alive, rule_ids(model)))
            return model

        monkeypatch.setattr(module, "results_document", watched_parse)
        monkeypatch.setattr(
            AshAggregatedResults,
            "model_validate_json",
            classmethod(recorded_validation),
        )

    def after_the_parse(self):
        """The validations that started once a copy was being watched."""
        return [(alive, rules) for alive, rules in self.validations if alive]


def _from_json(tmp_path):
    AshAggregatedResults.from_json(
        json_text(valid_results_document()), source=RESULTS_NAME
    )


def _load_model_of_a_text_held_as_a_string(tmp_path):
    text = json_text(valid_results_document())
    path = write_results(tmp_path / RESULTS_NAME, json.dumps(text))
    assert AshAggregatedResults.load_model(path) is not None


def _report(tmp_path):
    from automated_security_helper.cli.main import app

    output_dir = tmp_path / "out"
    write_results(output_dir / RESULTS_NAME, valid_results_document())
    result = CliRunner().invoke(
        app, ["report", "--format", "yaml", "--output-dir", str(output_dir)]
    )
    assert result.exit_code == 0, result.output


def _merge(tmp_path):
    from automated_security_helper.cli.merge import load_shard_results

    folder = tmp_path / "shard-0"
    write_results(folder / RESULTS_NAME, valid_results_document())
    assert len(load_shard_results([str(folder)])) == 1


def _inner_read_back(tmp_path):
    from automated_security_helper.interactions.run_ash_scan import (
        _read_back_inner_results,
    )

    path = write_results(tmp_path / "out" / RESULTS_NAME, valid_results_document())
    assert _read_back_inner_results(path, logging.getLogger("ash.test")) is not None


def _use_existing(tmp_path):
    from automated_security_helper.core.enums import ExportFormat
    from automated_security_helper.core.orchestrator import ASHScanOrchestrator

    results = write_results(tmp_path / "out" / RESULTS_NAME, valid_results_document())
    source = tmp_path / "src"
    source.mkdir()
    ASHScanOrchestrator.create(
        source_dir=source,
        output_dir=results.parent,
        existing_results_path=results,
        output_formats=[ExportFormat.YAML],
        config_overrides=["reporters.yaml.enabled=true"],
        show_progress=False,
        offline=True,
    )


READERS = [
    ("automated_security_helper.models.asharp_model", _from_json),
    (
        "automated_security_helper.models.asharp_model",
        _load_model_of_a_text_held_as_a_string,
    ),
    ("automated_security_helper.cli.report", _report),
    ("automated_security_helper.cli.merge", _merge),
    ("automated_security_helper.interactions.run_ash_scan", _inner_read_back),
    ("automated_security_helper.core.orchestrator", _use_existing),
]
READER_IDS = [
    "from-json",
    "load-model-of-a-json-string",
    "report",
    "merge",
    "inner-read-back",
    "use-existing",
]


@pytest.mark.parametrize(("module_name", "read"), READERS, ids=READER_IDS)
def test_the_parsed_copy_is_gone_before_the_model_validates_the_text(
    tmp_path, monkeypatch, module_name, read
):
    watch = _Watch(monkeypatch, importlib.import_module(module_name))

    read(tmp_path)

    assert len(watch.copies) == 1, f"{len(watch.copies)} parses for the check"
    validations = watch.after_the_parse()
    assert validations, "no JSON validation of the results followed the check"
    for alive, rules in validations:
        assert rules == RULES
        assert alive == [False], "the parsed copy was alive when the model validated"


def test_the_watch_sees_a_parsed_copy_that_is_kept_alive(monkeypatch):
    """Control: a copy held across the validation is seen alive, so the cases
    above can fail."""
    watch = _Watch(monkeypatch, asharp_model)
    text = json_text(valid_results_document())

    kept = asharp_model.results_document(text)
    AshAggregatedResults.model_validate_json(text)

    assert isinstance(kept, dict)
    assert watch.validations == [([True], RULES)]
