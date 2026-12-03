# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The CLI reference does not set the options of ``ash`` apart as ones only ``ash``
takes, and every anchor its banner gives as an example is on the page.

scripts/generate_cli_docs.py writes the options of ``ash`` as one table. ``ash`` with no
command runs a scan, and ``ash scan fs`` and ``ash scan workspace`` take most of the
same options, so a heading over that table that says only ``ash`` itself accepts them is
false. The banner at the top of the page gives an example of each kind of anchor, and an
example that is not an id on the page sends a reader nowhere: ``#scan--output-dir`` was
one, because the option belongs to ``ash scan fs`` and ``ash scan workspace``, as
``#scan-fs--output-dir`` and ``#scan-workspace--output-dir``.

What is asserted:

* The page has no heading that says only ``ash`` itself accepts the options of its
  table, and the table is still there: every option of ``ash`` is in it.
* Every anchor that the banner gives as an example is on the page as the ``id`` of an
  element. ``#ash`` is the exception, the id the renderer gives the heading of the root
  command. The banner gives an example of each kind of anchor: a command, an option
  and an argument.
"""

from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer.main

from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

SCRIPTS = Path(__file__).resolve().parents[3] / "scripts"


def _plugin_reference():
    """The module the generator reads the reporters from, imported by its bare name as
    the generator imports it, so a patch of it is the generator's."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return importlib.import_module("_plugin_reference")
    finally:
        sys.path.remove(str(SCRIPTS))


@pytest.fixture
def cli_docs(script_loader, monkeypatch):
    module = script_loader("generate_cli_docs")
    reference = _plugin_reference()
    # The notes on the page list the reporters this build has, which plugin discovery
    # finds. What is asserted does not depend on which, so discovery answers with one
    # built-in reporter.
    planted = [SimpleNamespace(name="sarif", builtin=True)]

    def discover(kind):
        return list(planted) if kind == "reporter" else []

    monkeypatch.setattr(reference, "discover", discover)
    # And where the generator would hold the name had it imported it once.
    monkeypatch.setattr(module, "discover", discover, raising=False)
    return module


@pytest.fixture
def root():
    return typer.main.get_command(app)


def test_the_options_of_ash_have_no_heading_that_says_only_ash_takes_them(
    cli_docs, root
):
    page, _stats = cli_docs.generate(root)

    # The control: the table is still on the page, with an entry for every option of
    # ``ash``, so what is absent is the heading and not the table.
    assert root.params, "the root command has no parameters"
    anchors = [cli_docs.param_anchor([], param) for param in root.params]
    missing = [a for a in anchors if f'<a id="{a}"></a>' not in page]
    assert missing == [], f"options of ash with no entry on the page: {missing}"

    lines = [line for line in page.splitlines() if "itself accepts" in line]
    assert lines == [], lines


def test_every_anchor_the_banner_gives_as_an_example_is_on_the_page(cli_docs, root):
    page, _stats = cli_docs.generate(root)

    banner = page.split("-->", 1)[0]
    examples = [
        anchor
        for line in banner.splitlines()
        if "e.g." in line
        for anchor in re.findall(r"#([a-z0-9-]+)", line.split("e.g.", 1)[1])
    ]
    # The controls: the banner gives a command, the root, an argument and an option,
    # which is an anchor with two hyphens and no ``arg-``.
    controls = {"scan", "config-init", "ash", "config-get--arg-config-path"}
    assert controls <= set(examples), examples
    assert any("--" in a and "--arg-" not in a for a in examples), examples

    missing = [a for a in examples if a != "ash" and f'id="{a}"' not in page]
    assert missing == [], f"example anchors with no id on the page: {missing}"
