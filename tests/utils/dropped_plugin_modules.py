"""The record of dropped plugin modules, built the way a scan builds it, for tests.

``dropped_plugin_modules_of`` is what the scan phase copies into the results'
``metadata.dropped_plugin_modules``, and every surface that counts or words a dropped
module (the exit message, the summary, the GitLab report) reads that record. A test of
a surface needs a record a scan could make, so these build one through the functions
the engine calls and do not write the record by hand:

* ``record_of_two_modules_shown_as_value``: the engine left out the classes of two
  modules that an environment entry names, which the run shows as ``<value>``.
* ``record_of_a_submodule_of_an_operator_package``: a config in the scanned tree named
  a submodule of a package that ``--ash-plugin-modules`` also names. The match is on
  the exact module name, so the entry is still recorded although the package's own
  import can run the submodule's plugins.
"""

from __future__ import annotations

from typing import Dict, Mapping, Sequence

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.plugin_module_trust import (
    OFF_HOST_PLUGIN_SENDS,
    drop_untrusted_off_host_plugins,
    dropped_plugin_modules_of,
    forget_dropped_plugin_modules_the_operator_loads,
    record_dropped_off_host_plugins,
)

#: An off-host plugin package, and what its plugins send.
KICS = "automated_security_helper.plugin_modules.ash_kics_plugins"
KICS_REASON = OFF_HOST_PLUGIN_SENDS[KICS]

#: How a run shows a module that an environment entry names.
MASKED = "<value>"


def a_class(name: str, module: str, *bases: type) -> type:
    """A class called ``name`` that says it is defined in ``module``."""
    made = type(name, bases, {})
    made.__module__ = module
    return made


def config_the_engine_left_classes_out_of(
    plugins: Mapping[str, Sequence[type]], shown: Mapping[str, str]
) -> AshConfig:
    """The config after the engine selects ``plugins`` and the operator names no module.

    The engine's two moves, in its order: the selection leaves out each class of an
    off-host package that no trusted module loads, and the recording keeps what was
    left out on the config. ``shown`` is how the run names its plugin modules, so a
    module inside an environment entry is recorded as the entry's label.
    """
    config = AshConfig()
    config._trusted_plugin_modules = ()
    selected = drop_untrusted_off_host_plugins(config, plugins, [])
    record_dropped_off_host_plugins(config, plugins, selected, shown)
    return config


def record_of_two_modules_shown_as_value() -> Dict[str, str]:
    """``dropped_plugin_modules_of`` a config whose engine left out two modules' classes.

    Both modules are inside an environment entry the run shows as ``<value>``, and
    both classes derive from the KICS scanner, so the two modules share a reason too.
    """
    base = a_class("KicsBase", f"{KICS}.kics_scanner")
    plugins = {
        "scanner": [
            a_class("FirstScanner", "acme_ash_plugins.kics_variant", base),
            a_class("SecondScanner", "other_ash_plugins.kics_variant", base),
        ]
    }
    shown = {"acme_ash_plugins": MASKED, "other_ash_plugins": MASKED}
    return dropped_plugin_modules_of(
        config_the_engine_left_classes_out_of(plugins, shown)
    )


def record_of_a_submodule_of_an_operator_package() -> Dict[str, str]:
    """``dropped_plugin_modules_of`` a config that dropped a submodule of the operator's package.

    The tree's config named ``<package>.kics_scanner`` and the confinement dropped the
    entry. The operator names ``<package>``, and the engine forgets only the modules
    the operator names exactly, so the submodule stays in the record.
    """
    submodule = f"{KICS}.kics_scanner"
    pair = (submodule, KICS_REASON)
    config = AshConfig()
    config._dropped_plugin_modules = [pair]
    config._dropped_plugin_module_real_names = {pair: [submodule]}
    forget_dropped_plugin_modules_the_operator_loads(config, [KICS])
    return dropped_plugin_modules_of(config)
