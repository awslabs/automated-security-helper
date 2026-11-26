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


def _resolved(tmp_path, monkeypatch, middle_lines):
    source = tmp_path / "repo"
    package = source / STANDIN
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("STANDIN_LOADED = True\n")
    listed = "".join(f"  - {name}\n" for name in [TRIVY, *middle_lines, AWS])
    (source / ".ash.yaml").write_text(
        f"project_name: scanned\nash_plugin_modules:\n{listed}"
    )
    monkeypatch.syspath_prepend(str(source))
    monkeypatch.chdir(source)
    return resolve_config(source_dir=source)


def _about_modules(capture):
    return [
        record
        for record in ash_warnings(capture)
        if "ash_plugin_modules" in record.getMessage()
    ]


def test_the_control_keeps_every_installed_module(tmp_path, monkeypatch, capture):
    config = _resolved(tmp_path, monkeypatch, [SNYK])
    assert config.ash_plugin_modules == [TRIVY, SNYK, AWS]
    assert _about_modules(capture) == []


def test_a_module_that_is_not_importable_is_dropped_and_named_once(
    tmp_path, monkeypatch, capture
):
    config = _resolved(tmp_path, monkeypatch, ["no_such_ash_plugins"])
    assert config.ash_plugin_modules == [TRIVY, AWS]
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
    assert config.ash_plugin_modules == [TRIVY, AWS]
    assert STANDIN not in sys.modules
    assert len(_about_modules(capture)) == 1
    assert_ash_warning_naming(capture, "Ignoring ash_plugin_modules entries", STANDIN)


def test_a_dropped_module_written_twice_is_named_once(tmp_path, monkeypatch, capture):
    config = _resolved(
        tmp_path, monkeypatch, ["no_such_ash_plugins", "no_such_ash_plugins"]
    )
    assert config.ash_plugin_modules == [TRIVY, AWS]
    assert len(_about_modules(capture)) == 1
    assert_ash_warning_naming(capture, "no_such_ash_plugins")
