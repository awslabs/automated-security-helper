"""A dropped plugin module is one row of the record, whatever name it is shown by.

``dropped_plugin_modules_of`` is what the scan phase copies into the results'
``metadata.dropped_plugin_modules``, and every count a surface prints is the number of
that record's rows: the exit message, the summary and the GitLab report all read it. An
entry a file read from the environment is shown as ``<value>``, so two modules it names
shared one row, and a scan that left two modules out said it left out one.

Each module is a row now. The first keeps ``<value>`` and the later ones are numbered
``<value>#2``, ``<value>#3``, as the redaction of an MCP refusal's context numbers keys
that hide to the same text, which shows no more of any module than ``<value>`` does.

A module the operator's package can load is still a row when only the package is named,
because the match is on the exact module name. A pair some of whose modules the
operator does name keeps only the modules that are still dropped.
"""

from __future__ import annotations

import pytest

from automated_security_helper.config.plugin_module_trust import (
    OFF_HOST_PLUGIN_SENDS,
    dropped_plugin_modules_of,
    forget_dropped_plugin_modules_the_operator_loads,
)
from automated_security_helper.config.resolve_config import resolve_config
from tests.utils.dropped_plugin_modules import (
    KICS,
    KICS_REASON,
    MASKED,
    a_class,
    config_the_engine_left_classes_out_of,
    record_of_a_submodule_of_an_operator_package,
    record_of_two_modules_shown_as_value,
)

pytestmark = pytest.mark.unit

AWS = "automated_security_helper.plugin_modules.ash_aws_plugins"
AWS_REASON = OFF_HOST_PLUGIN_SENDS[AWS]

#: A tree config whose two entries each read their module from the environment.
_TREE_READING_TWO = (
    "project_name: scanned\nash_plugin_modules:\n"
    "  - ${ASH_TEST_DROPPED_FIRST}\n  - ${ASH_TEST_DROPPED_SECOND}\n"
)
FIRST_VARIABLE = "ASH_TEST_DROPPED_FIRST"
SECOND_VARIABLE = "ASH_TEST_DROPPED_SECOND"


def _tree_reading_two(tmp_path):
    source = tmp_path / "repo"
    source.mkdir()
    (source / ".ash.yaml").write_text(_TREE_READING_TWO, encoding="utf-8")
    return source


# --------------------------------------------------------------------------- #
# Two modules shown as <value> are two rows
# --------------------------------------------------------------------------- #


def test_two_modules_shown_as_value_are_two_rows():
    """Red at the base: both modules have the pair ``("<value>", reason)``, which the
    config records once, so the record held one row for the two."""
    recorded = record_of_two_modules_shown_as_value()

    assert recorded == {MASKED: KICS_REASON, f"{MASKED}#2": KICS_REASON}
    # No more of either module is shown than before.
    assert "acme_ash_plugins" not in str(recorded)
    assert "other_ash_plugins" not in str(recorded)


def test_two_modules_shown_as_value_keep_a_reason_each():
    """Red at the base: the two reasons were joined under the one row, as if a single
    module had been dropped for both."""
    kics_base = a_class("KicsBase", f"{KICS}.kics_scanner")
    aws_base = a_class("AwsBase", f"{AWS}.s3_reporter")
    plugins = {
        "scanner": [
            a_class("FirstScanner", "acme_ash_plugins.kics_variant", kics_base)
        ],
        "reporter": [
            a_class("SecondReporter", "other_ash_plugins.s3_variant", aws_base)
        ],
    }
    shown = {"acme_ash_plugins": MASKED, "other_ash_plugins": MASKED}

    config = config_the_engine_left_classes_out_of(plugins, shown)

    assert dropped_plugin_modules_of(config) == {
        MASKED: KICS_REASON,
        f"{MASKED}#2": AWS_REASON,
    }


@pytest.mark.parametrize(
    "second",
    [KICS, f"{AWS}.s3_reporter"],
    ids=["another-package", "the-same-package"],
)
def test_two_entries_read_from_the_environment_that_the_config_drops_are_two_rows(
    tmp_path, monkeypatch, second
):
    """Red at the base: the confinement records ``("<value>", reason)`` for each entry,
    and two entries of one package have the same pair, which is recorded once."""
    monkeypatch.setenv(FIRST_VARIABLE, AWS)
    monkeypatch.setenv(SECOND_VARIABLE, second)

    config = resolve_config(source_dir=_tree_reading_two(tmp_path))

    recorded = dropped_plugin_modules_of(config)
    assert list(recorded) == [MASKED, f"{MASKED}#2"], recorded
    assert AWS not in str(recorded), recorded
    assert second not in str(recorded), recorded


# --------------------------------------------------------------------------- #
# What stays as it was
# --------------------------------------------------------------------------- #


def test_one_module_shown_as_value_that_was_dropped_for_two_reasons_is_one_row():
    """Control, green at the base and after: a module is one row however many reasons
    it was dropped for, and the reasons are joined."""
    kics_base = a_class("KicsBase", f"{KICS}.kics_scanner")
    aws_base = a_class("AwsBase", f"{AWS}.s3_reporter")
    module = "acme_ash_plugins.both"
    plugins = {
        "scanner": [a_class("DerivedScanner", module, kics_base)],
        "reporter": [a_class("DerivedReporter", module, aws_base)],
    }

    config = config_the_engine_left_classes_out_of(
        plugins, {"acme_ash_plugins": MASKED}
    )

    assert dropped_plugin_modules_of(config) == {MASKED: f"{KICS_REASON}; {AWS_REASON}"}


def test_modules_shown_as_they_are_written_stay_under_their_own_names():
    """Control, green at the base and after: nothing is numbered unless a shown name
    is shared."""
    base = a_class("KicsBase", f"{KICS}.kics_scanner")
    plugins = {
        "scanner": [
            a_class("FirstScanner", "plain_one_ash_plugins.scanner", base),
            a_class("SecondScanner", "plain_two_ash_plugins.scanner", base),
        ]
    }

    config = config_the_engine_left_classes_out_of(plugins, {})

    assert dropped_plugin_modules_of(config) == {
        "plain_one_ash_plugins.scanner": KICS_REASON,
        "plain_two_ash_plugins.scanner": KICS_REASON,
    }


# --------------------------------------------------------------------------- #
# The modules the operator names
# --------------------------------------------------------------------------- #


def test_a_submodule_of_a_package_the_operator_names_is_still_a_row():
    """Control, green at the base and after: only the exact module name is matched,
    so the record keeps the submodule although the package's own import can run its
    plugins, and the scan reads as incomplete."""
    assert record_of_a_submodule_of_an_operator_package() == {
        f"{KICS}.kics_scanner": KICS_REASON
    }


def test_a_pair_the_operator_names_in_part_keeps_only_the_modules_still_dropped(
    tmp_path, monkeypatch
):
    """Green at the base and after: the two entries share one pair, the operator names
    one of them by its exact name, and the other is the one module still dropped. A
    count that kept the module the operator names would read two."""
    monkeypatch.setenv(FIRST_VARIABLE, AWS)
    monkeypatch.setenv(SECOND_VARIABLE, f"{AWS}.s3_reporter")
    config = resolve_config(source_dir=_tree_reading_two(tmp_path))

    forget_dropped_plugin_modules_the_operator_loads(config, [AWS])

    assert dropped_plugin_modules_of(config) == {MASKED: AWS_REASON}


def test_a_pair_the_operator_names_whole_leaves_the_record(tmp_path, monkeypatch):
    """Control, green at the base and after: every module behind the pair is the
    operator's, so nothing is dropped."""
    monkeypatch.setenv(FIRST_VARIABLE, AWS)
    monkeypatch.setenv(SECOND_VARIABLE, f"{AWS}.s3_reporter")
    config = resolve_config(source_dir=_tree_reading_two(tmp_path))

    forget_dropped_plugin_modules_the_operator_loads(
        config, [AWS, f"{AWS}.s3_reporter"]
    )

    assert dropped_plugin_modules_of(config) == {}
