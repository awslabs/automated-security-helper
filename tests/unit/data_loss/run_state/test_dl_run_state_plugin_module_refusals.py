"""A bad entry in the plugin module list refuses the run and is the only one named.

The list is checked before any module is imported, so a refused entry runs no
code and the valid entries beside it are not named as refused. Nothing is
imported in these cases.
"""

import pytest

from automated_security_helper.plugins.loader import (
    PluginLoadFailure,
    PluginModuleImportError,
    PluginModuleNamespaceError,
    refuse_failed_plugin_imports,
    refuse_plugin_modules_outside_namespace,
)
from tests.unit.data_loss.dl_kit.dl_mutations import LONE_SURROGATE
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit

FIRST = "alpha_ash_plugins"
LAST = "gamma_ash_plugins"


def _with_middle(middle):
    return [FIRST, middle, LAST]


def test_the_control_list_is_accepted():
    refuse_plugin_modules_outside_namespace(_with_middle("beta_ash_plugins"))


def test_an_empty_entry_names_nothing_and_is_ignored():
    refuse_plugin_modules_outside_namespace(_with_middle(""))


REFUSED = [
    pytest.param(
        5,
        "5",
        ["'5'", "not a dotted path of Python identifiers"],
        id="wrong-type",
    ),
    pytest.param(
        "beta_ash_plugin",
        "beta_ash_plugin",
        ["'beta_ash_plugin'", "outside ASH's plugin namespace"],
        id="bad-enum",
    ),
    pytest.param(
        "automated_security_helper.plugin_modules",
        "automated_security_helper.plugin_modules",
        ["automated_security_helper.plugin_modules", "ASH's plugin root"],
        id="bad-path",
    ),
    pytest.param(
        "beta" + LONE_SURROGATE + "_ash_plugins",
        "beta" + LONE_SURROGATE + "_ash_plugins",
        ["not a dotted path"],
        id="lone-surrogate",
    ),
]


@pytest.mark.parametrize("middle, entry, needles", REFUSED)
def test_the_refusal_names_the_bad_entry_alone(middle, entry, needles):
    with pytest.raises(PluginModuleNamespaceError) as excinfo:
        refuse_plugin_modules_outside_namespace(_with_middle(middle))
    assert_refusal(excinfo, PluginModuleNamespaceError, *needles)
    assert excinfo.value.entries == (entry,)
    assert FIRST not in str(excinfo.value)
    assert LAST not in str(excinfo.value)


def test_an_entry_written_twice_is_named_once():
    entries = [FIRST, "beta_ash_plugin", "beta_ash_plugin", LAST]
    with pytest.raises(PluginModuleNamespaceError) as excinfo:
        refuse_plugin_modules_outside_namespace(entries)
    assert excinfo.value.entries == ("beta_ash_plugin",)


@pytest.mark.parametrize("stage", ["import", "register"])
def test_a_module_that_failed_to_load_refuses_the_run_naming_it(stage):
    record = {
        "beta_ash_plugins": PluginLoadFailure(
            recorded="ModuleNotFoundError: no module named beta_ash_plugins",
            kind="ModuleNotFoundError",
            stage=stage,
        )
    }
    with pytest.raises(PluginModuleImportError) as excinfo:
        refuse_failed_plugin_imports(_with_middle("beta_ash_plugins"), record)
    assert_refusal(excinfo, PluginModuleImportError, "'beta_ash_plugins'")
    assert excinfo.value.entries == ("beta_ash_plugins",)
    assert FIRST not in str(excinfo.value)
    assert LAST not in str(excinfo.value)
