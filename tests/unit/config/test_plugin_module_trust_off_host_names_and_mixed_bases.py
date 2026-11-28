# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Three judgments of the off-host plugin packages in ``plugin_module_trust``.

* A name is an off-host package's whatever its case. An import on a
  case-insensitive file system with ``PYTHONCASEOK`` set loads the package's
  files under a differently cased module name, and the name check has to
  treat that name as the package.
* A class that mixes in two off-host classes from different modules of one
  package is kept only when the trusted names cover both. Looking at the first
  one per package kept the class when only that one's module was trusted.
* A class the scan leaves out is recorded on the config, under the module that
  defines it, with what the off-host package it comes from sends. The step only
  logged the drop, so the results, the exit status and the summary read a scan
  that lost the class as complete.
"""

from __future__ import annotations

import pytest

from automated_security_helper.config import plugin_module_trust
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.plugin_module_trust import (
    OFF_HOST_PLUGIN_SENDS,
    drop_untrusted_off_host_plugins,
    dropped_plugin_modules_of,
    off_host_package,
)

pytestmark = pytest.mark.unit

AWS = "automated_security_helper.plugin_modules.ash_aws_plugins"
KICS = "automated_security_helper.plugin_modules.ash_kics_plugins"
SNYK = "automated_security_helper.plugin_modules.ash_snyk_plugins"


def _class(name: str, module: str, *bases: type) -> type:
    made = type(name, bases, {})
    made.__module__ = module
    return made


def test_a_differently_cased_name_is_still_the_off_host_package():
    assert off_host_package(AWS) == AWS
    assert off_host_package(AWS.upper()) == AWS
    assert off_host_package(f"{AWS.title()}.reporters") == AWS
    # The control: a name that only starts like the package is not inside it.
    assert off_host_package(f"{AWS}_extras") is None


def _drop(plugins, trusted):
    config = AshConfig()
    config._trusted_plugin_modules = ()
    return drop_untrusted_off_host_plugins(config, plugins, trusted)


def test_a_class_mixing_in_a_second_off_host_module_needs_both_trusted():
    first = _class("FirstReporter", f"{AWS}.first_reporter")
    second = _class("SecondReporter", f"{AWS}.second_reporter")
    mixed = _class("MixedReporter", "other_ash_plugins.reporter", first, second)
    plugins = {"reporter": [mixed]}

    assert _drop(plugins, [f"{AWS}.first_reporter"]) == {"reporter": []}
    assert _drop(plugins, [f"{AWS}.second_reporter"]) == {"reporter": []}
    # Both modules, or the package around them, cover the class.
    both = [f"{AWS}.first_reporter", f"{AWS}.second_reporter"]
    assert _drop(plugins, both) == plugins
    assert _drop(plugins, [AWS]) == plugins


def test_a_base_of_a_trusted_modules_class_is_covered_with_it():
    """The control: trusting the module of a class covers what that class
    derives from in its own package."""
    root = _class("RootReporter", f"{AWS}.root_reporter")
    leaf = _class("LeafReporter", f"{AWS}.leaf_reporter", root)
    derived = _class("DerivedReporter", "other_ash_plugins.reporter", leaf)
    plugins = {"reporter": [derived]}

    assert _drop(plugins, [f"{AWS}.leaf_reporter"]) == plugins
    assert _drop(plugins, [f"{AWS}.root_reporter"]) == {"reporter": []}


# --------------------------------------------------------------------------- #
# What the step leaves out is recorded on the config
# --------------------------------------------------------------------------- #
#
# ScanExecutionEngine selects a scan's plugins with
# ``drop_untrusted_off_host_plugins`` and then hands what it was given and what
# came back to ``record_dropped_off_host_plugins`` (core/execution_engine.py). The
# scan phase copies the config's record into the results, where the completeness
# verdict reads it (core/phases/scan_phase.py). ``ash plugin list`` and
# ``ash report`` call the function alone, so they record nothing.


def _as_the_engine_selects(plugins, operator_modules, shown=None):
    """The config and the selection after the engine's two calls over ``plugins``.

    The second call is looked up by name: before the change that adds it the engine
    makes no such call, so the cells that read the record find none, and the
    controls below, which hold before and after, still run.
    """
    config = AshConfig()
    config._trusted_plugin_modules = ()
    selected = drop_untrusted_off_host_plugins(config, plugins, operator_modules)
    record = getattr(plugin_module_trust, "record_dropped_off_host_plugins", None)
    if record is not None:
        record(config, plugins, selected, shown)
    return config, selected


def test_a_dropped_class_is_recorded_under_the_module_that_defines_it():
    """Red before the change: the engine logs the drop and nothing keeps it."""
    module = f"{AWS}.first_reporter"
    reason = OFF_HOST_PLUGIN_SENDS[AWS]
    reporter = _class("FirstReporter", module)

    config, selected = _as_the_engine_selects({"reporter": [reporter]}, [])

    assert selected == {"reporter": []}
    assert config._dropped_plugin_modules == [(module, reason)]
    assert dropped_plugin_modules_of(config) == {module: reason}


def test_a_subclass_is_recorded_under_the_module_that_defines_it():
    """Red before the change: the subclass is dropped and no record names it."""
    base = _class("BaseReporter", f"{AWS}.base_reporter")
    derived = _class("DerivedReporter", "other_ash_plugins.reporter", base)

    config, selected = _as_the_engine_selects({"reporter": [derived]}, [])

    assert selected == {"reporter": []}
    # The module is the subclass's own; the reason is its off-host base's package's.
    assert dropped_plugin_modules_of(config) == {
        "other_ash_plugins.reporter": OFF_HOST_PLUGIN_SENDS[AWS]
    }


def test_a_class_over_bases_of_two_off_host_packages_gets_both_reasons_joined():
    """Red before the change: nothing is recorded for the class at all."""
    scanner_base = _class("ScannerBase", f"{SNYK}.snyk_code_scanner")
    reporter_base = _class("ReporterBase", f"{AWS}.s3_reporter")
    both = _class("Both", "other_ash_plugins.both", scanner_base, reporter_base)

    config, _ = _as_the_engine_selects({"scanner": [both]}, [])

    reason = f"{OFF_HOST_PLUGIN_SENDS[SNYK]}; {OFF_HOST_PLUGIN_SENDS[AWS]}"
    assert dropped_plugin_modules_of(config) == {"other_ash_plugins.both": reason}


def test_a_class_mixing_in_two_modules_of_one_package_gets_that_reason_once():
    """Red before the change: nothing is recorded for the class at all."""
    first = _class("FirstReporter", f"{AWS}.first_reporter")
    second = _class("SecondReporter", f"{AWS}.second_reporter")
    mixed = _class("MixedReporter", "other_ash_plugins.reporter", first, second)

    config, _ = _as_the_engine_selects({"reporter": [mixed]}, [])

    assert dropped_plugin_modules_of(config) == {
        "other_ash_plugins.reporter": OFF_HOST_PLUGIN_SENDS[AWS]
    }


def test_classes_of_one_module_are_recorded_once_per_reason_and_joined_by_module():
    """Red before the change: nothing is recorded for the classes at all."""
    scanner_base = _class("ScannerBase", f"{SNYK}.snyk_code_scanner")
    reporter_base = _class("ReporterBase", f"{AWS}.s3_reporter")
    module = "other_ash_plugins.both"
    scanner = _class("DerivedScanner", module, scanner_base)
    twin = _class("TwinScanner", module, scanner_base)
    reporter = _class("DerivedReporter", module, reporter_base)
    plugins = {"scanner": [scanner, twin], "reporter": [reporter]}

    config, _ = _as_the_engine_selects(plugins, [])

    snyk, aws = OFF_HOST_PLUGIN_SENDS[SNYK], OFF_HOST_PLUGIN_SENDS[AWS]
    assert config._dropped_plugin_modules == [(module, snyk), (module, aws)]
    assert dropped_plugin_modules_of(config) == {module: f"{snyk}; {aws}"}


def test_a_module_an_environment_entry_names_is_recorded_as_the_run_shows_it():
    """Red before the change: nothing is recorded for either class.

    A value a config read from the environment is never printed, and this record
    reaches the results file and the MCP payload. The run's map of its module names
    (``merged_module_names``) shows such a module, and one inside it, as ``<value>``;
    a module the file wrote is shown as it is.
    """
    kics_base = _class("KicsBase", f"{KICS}.kics_scanner")
    hidden = _class("HiddenScanner", "acme_ash_plugins.kics_variant", kics_base)
    plain = _class("PlainScanner", "plain_ash_plugins.scanner", kics_base)
    shown = {"acme_ash_plugins": "<value>", "plain_ash_plugins": "plain_ash_plugins"}

    config, _ = _as_the_engine_selects({"scanner": [hidden, plain]}, [], shown)

    reason = OFF_HOST_PLUGIN_SENDS[KICS]
    recorded = dropped_plugin_modules_of(config)
    assert recorded == {"<value>": reason, "plain_ash_plugins.scanner": reason}
    assert "acme_ash_plugins" not in str(recorded)


def test_a_class_the_trusted_names_cover_is_kept_and_recorded_nowhere():
    """Control, green before and after the change."""
    root = _class("RootReporter", f"{AWS}.root_reporter")
    leaf = _class("LeafReporter", f"{AWS}.leaf_reporter", root)
    derived = _class("DerivedReporter", "other_ash_plugins.reporter", leaf)
    plugins = {"reporter": [derived]}

    for names in (["other_ash_plugins"], [AWS], [f"{AWS}.leaf_reporter"]):
        config, selected = _as_the_engine_selects(plugins, names)

        assert selected == plugins, names
        assert config._dropped_plugin_modules == [], names
        assert dropped_plugin_modules_of(config) == {}, names


def test_a_scan_that_drops_no_class_records_nothing():
    """Control, green before and after the change."""
    local = _class("LocalScanner", "other_ash_plugins.scanner")

    config, selected = _as_the_engine_selects({"scanner": [local]}, [])

    assert selected == {"scanner": [local]}
    assert config._dropped_plugin_modules == []
    assert dropped_plugin_modules_of(config) == {}


def test_the_selection_function_alone_records_nothing():
    """Control, green before and after the change: ``ash plugin list`` and
    ``ash report`` call the function without the recording call, so what they drop
    is logged as it was and kept nowhere."""
    first = _class("FirstReporter", f"{AWS}.first_reporter")
    config = AshConfig()
    config._trusted_plugin_modules = ()

    selected = drop_untrusted_off_host_plugins(config, {"reporter": [first]}, [])

    assert selected == {"reporter": []}
    assert config._dropped_plugin_modules == []


def test_the_recording_leaves_the_selection_and_its_input_as_they_were():
    """Control, green before and after the change: the function's return value is
    what it was, and the mapping it is given is not changed by the recording."""
    first = _class("FirstReporter", f"{AWS}.first_reporter")
    local = _class("LocalReporter", "other_ash_plugins.reporter")
    plugins = {"reporter": [first, local]}
    given = {kind: list(classes) for kind, classes in plugins.items()}

    _, selected = _as_the_engine_selects(plugins, [])

    assert selected == {"reporter": [local]}
    assert plugins == given
