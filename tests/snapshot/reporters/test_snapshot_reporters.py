# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What every built-in reporter writes, for each of the four model shapes.

The fourth shape, ``support-notices``, is the single-directory scan of a host ASH
supports only in part: the ``single`` model with the support notices such a run
records in its metadata. Its snapshots differ from the ``single`` ones by what each
reporter does with them.

One snapshot file per reporter and shape, stored with the extension of the file ASH
writes (``ash.summary.md`` is snapshotted as ``.md``), so a change to any report a
user opens shows up as a diff of that document. The model is the canonical fixture
scan from tests/snapshot/support/fixture_model.py, built through ASH's own
aggregation, so a change to aggregation, suppression or metrics shows up here too.

The YAML report of the ``support-notices`` shape is the one exception. The notices
are all it adds to the ``single`` report, so it has no snapshot file: a second copy of
the whole report would have to be regenerated and diffed by hand with every change to
the first. The test holds it to the ``single`` snapshot instead, apart from
``metadata.support_notices``, which it holds to the notices the model records.

The two workspace shapes render each reporter against the unified workspace model
with the context ``emit_workspace_reports`` uses. That is the document a MERGED or
WORKSPACE_SCOPED reporter writes to the workspace ``reports/`` directory. For a
PER_PROJECT reporter ASH withholds the document and writes a manifest entry instead
(snapshotted in test_snapshot_reporters_workspace.py); its snapshot here records what
it would emit for an N-project model, which is the evidence behind that ruling.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tests.snapshot.support.reporter_catalog import (
    AWS_REPORTER_NAMES,
    BUILTIN_REPORTER_NAMES,
    MODEL_VARIANTS,
    SINGLE_PROJECT_VARIANTS,
    build_reporter,
    reporter_classes,
    snapshot_extension,
)

pytestmark = pytest.mark.unit

#: The model shape whose YAML report has no snapshot of its own; it is held to the
#: ``single`` one instead (see ``_assert_yaml_adds_only_the_notices``).
NOTICES_VARIANT = "support-notices"

#: The snapshot of the ``single`` shape's YAML report, where syrupy stores it:
#: ``__snapshots__/<this module>/<test name>[<reporter>-<shape>].<extension>``.
YAML_SINGLE_SNAPSHOT = (
    Path(__file__).parent
    / "__snapshots__"
    / Path(__file__).stem
    / "test_builtin_reporter_output[yaml-single].yaml"
)


def test_every_registered_reporter_is_snapshotted():
    """The registry and the snapshotted set are the same set of names.

    Read from both places a reporter can be registered: the plugin packages'
    ``ASH_REPORTERS`` lists, which plugin discovery reads, and every class under
    ``automated_security_helper.plugin_modules`` that ``@ash_reporter_plugin``
    marked. The second is found by importing the modules rather than by reading
    the plugin manager's registry, which is process-global state that only the
    manager may touch (tests/unit/workspace/test_project_isolation.py).
    """
    import importlib
    import pkgutil

    import automated_security_helper.plugin_modules as plugin_modules

    classes = reporter_classes()
    assert set(classes) == set(BUILTIN_REPORTER_NAMES) | set(AWS_REPORTER_NAMES)

    decorated: set[str] = set()
    unimportable: dict[str, str] = {}
    for info in pkgutil.walk_packages(
        plugin_modules.__path__, prefix=f"{plugin_modules.__name__}."
    ):
        try:
            module = importlib.import_module(info.name)
        except ImportError as exc:  # an optional scanner dependency, say
            unimportable[info.name] = str(exc)
            continue
        decorated.update(
            obj.__name__
            for obj in vars(module).values()
            if isinstance(obj, type)
            and getattr(obj, "ash_plugin_type", None) == "reporter"
            and obj.__module__ == module.__name__
        )
    # A reporter module that cannot be imported would be missing from both
    # sides of the comparison, so it has to fail here instead.
    assert not {name for name in unimportable if "reporter" in name}, unimportable
    assert decorated == {cls.__name__ for cls in classes.values()}


def _assert_yaml_adds_only_the_notices(document, model, normalizer):
    """Hold the ``support-notices`` YAML report to the ``single`` one.

    The two shapes differ by ``metadata.support_notices`` alone. That key must hold
    the notices the model records; what the notices contain is snapshotted once, as
    the results file writes them (test_snapshot_reporters_support_notices.py).
    Everything else must equal the ``single`` snapshot, so recording notices changes
    nothing around them. The report and the recorded notices are normalized as a
    snapshot's input is, so the comparison masks what a snapshot masks.

    Not checked here is how the notices are laid out as text (folding and quoting).
    That is the YAML writer's, as it is for every other value in the report.
    """
    report = yaml.safe_load(normalizer.text(document))
    single = yaml.safe_load(YAML_SINGLE_SNAPSHOT.read_text(encoding="utf-8"))
    notices = model.metadata.support_notices or []
    dumped = [notice.model_dump(mode="json") for notice in notices]
    recorded = normalizer.data(dumped)

    # Set aside, so that what is left is compared with the single report.
    written = report["metadata"].pop("support_notices", None)
    assert written is not None, (
        "the yaml report has no metadata.support_notices, though the model "
        f"records {len(recorded)} of them"
    )
    assert written == recorded, (
        "metadata.support_notices in the yaml report is not what the model records"
    )

    assert report.keys() == single.keys(), (
        "the yaml reports of the two shapes have different sections: "
        f"{sorted(report.keys() ^ single.keys())}"
    )
    for section, expected in single.items():
        assert report[section] == expected, (
            f"section {section!r} of the yaml report differs from the single "
            "shape's, which the notices do not touch"
        )


@pytest.mark.parametrize("variant", MODEL_VARIANTS)
@pytest.mark.parametrize("reporter_name", BUILTIN_REPORTER_NAMES)
def test_builtin_reporter_output(
    reporter_name, variant, fixture_variant, text_snapshot, snapshot_normalizer
):
    model, context = fixture_variant(variant)
    reporter = build_reporter(reporter_classes()[reporter_name], context)
    if reporter_name == "asff" and variant not in SINGLE_PROJECT_VARIANTS:
        with pytest.raises(ValueError, match="asff exports one project at a time"):
            reporter.report(model)
        return

    document = reporter.report(model)

    if reporter_name == "yaml" and variant == NOTICES_VARIANT:
        _assert_yaml_adds_only_the_notices(document, model, snapshot_normalizer)
        return

    assert document == text_snapshot(snapshot_extension(reporter))


@pytest.mark.parametrize("variant", ["workspace", "skipped-workspace"])
def test_workspace_project_rows(variant, fixture_variant, snapshot):
    """The per-project rows the markdown, text and html Projects sections render."""
    from automated_security_helper.plugin_modules.ash_builtin.reporters.workspace_section import (
        workspace_project_rows,
    )
    from automated_security_helper.plugin_modules.ash_builtin.reporters.workspace_skipped_rows import (
        skipped_project_detail,
        skipped_projects,
    )

    model, _ = fixture_variant(variant)

    assert {
        "project_rows": workspace_project_rows(model),
        "skipped_projects": [
            {
                "entry": entry.model_dump(mode="json"),
                "detail": skipped_project_detail(entry),
            }
            for entry in skipped_projects(model)
        ],
    } == snapshot
