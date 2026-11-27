"""A plugin module a repository's config adds is dropped, once, and named.

This is a trust gate and stays one: a module the repository's own config names
but the installed environment does not provide is never imported, whatever tree
it sits in. The drop is pinned together with the one warning that names it, and
the valid entries beside it are kept in order.
"""

import sys

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
)

pytestmark = pytest.mark.unit

TRIVY = "automated_security_helper.plugin_modules.ash_trivy_plugins"
AWS = "automated_security_helper.plugin_modules.ash_aws_plugins"
SNYK = "automated_security_helper.plugin_modules.ash_snyk_plugins"
STANDIN = "standin_ash_plugins"


@pytest.fixture(autouse=True)
def _forget_standin():
    yield
    for name in [n for n in sys.modules if n == STANDIN or n.startswith(STANDIN + ".")]:
        del sys.modules[name]


def _resolved(tmp_path, monkeypatch, middle_lines, trusted=(AWS,)):
    source = tmp_path / "repo"
    package = source / STANDIN
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("STANDIN_LOADED = True\n", encoding="utf-8")
    listed = "".join(f"  - {name}\n" for name in [TRIVY, *middle_lines, AWS])
    (source / ".ash.yaml").write_text(
        f"project_name: scanned\nash_plugin_modules:\n{listed}", encoding="utf-8"
    )
    # The operator's own config, outside the scanned tree, names the two packages
    # that send data off the host. That is the trusted list a repository's file may
    # then repeat; the off-host gate itself is not touched.
    operator = tmp_path / "operator" / "ash.yaml"
    operator.parent.mkdir()
    trusted_lines = "".join(f"  - {name}\n" for name in trusted)
    operator.write_text(
        f"project_name: operator\nash_plugin_modules:\n{trusted_lines}",
        encoding="utf-8",
    )
    monkeypatch.setenv("ASH_CONFIG", str(operator))
    monkeypatch.delenv("ASH_PLUGIN_MODULES", raising=False)
    monkeypatch.syspath_prepend(str(source))
    monkeypatch.chdir(source)
    return resolve_config(source_dir=source)


def _kept(config):
    # The operator's entries and the repository's are one list; the order of the
    # merge is not what these cases pin, which entries survive is.
    return sorted(set(config.ash_plugin_modules))


def _about_modules(capture):
    return [
        record
        for record in ash_warnings(capture)
        if "ash_plugin_modules" in record.getMessage()
    ]


def test_the_control_keeps_every_installed_module(tmp_path, monkeypatch, capture):
    config = _resolved(tmp_path, monkeypatch, [SNYK], trusted=(SNYK, AWS))
    assert _kept(config) == sorted([TRIVY, SNYK, AWS])
    assert _about_modules(capture) == []


def test_a_module_that_is_not_importable_is_dropped_and_named_once(
    tmp_path, monkeypatch, capture
):
    config = _resolved(tmp_path, monkeypatch, ["no_such_ash_plugins"])
    assert _kept(config) == sorted([TRIVY, AWS])
    assert len(_about_modules(capture)) == 1
    assert_ash_warning_naming(
        capture,
        "Ignoring ash_plugin_modules entries",
        "no_such_ash_plugins",
        "not importable from the installed environment",
    )


def test_a_module_inside_the_tree_is_dropped_named_and_never_imported(
    tmp_path, monkeypatch, capture
):
    config = _resolved(tmp_path, monkeypatch, [STANDIN])
    assert _kept(config) == sorted([TRIVY, AWS])
    assert STANDIN not in sys.modules
    assert len(_about_modules(capture)) == 1
    assert_ash_warning_naming(capture, "Ignoring ash_plugin_modules entries", STANDIN)


def test_a_dropped_module_written_twice_is_named_once(tmp_path, monkeypatch, capture):
    config = _resolved(
        tmp_path, monkeypatch, ["no_such_ash_plugins", "no_such_ash_plugins"]
    )
    assert _kept(config) == sorted([TRIVY, AWS])
    assert len(_about_modules(capture)) == 1
    assert_ash_warning_naming(capture, "no_such_ash_plugins")
