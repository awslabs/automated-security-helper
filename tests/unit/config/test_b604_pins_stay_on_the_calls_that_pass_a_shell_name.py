# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The self-scan's B604 pins stay on the calls that pass a shell name.

Why this exists
---------------
Bandit's B604 rule reports a call that passes a ``shell`` keyword. In
``automated_security_helper/base/support_register.py`` and
``scripts/_matrix_modes.py`` that keyword is a field of a frozen dataclass record
(``HostFacts``, ``Match``, ``_Wrapper``, ``WrapperInput``) and holds a shell name
such as ``pwsh`` or ``bash``; no process starts at any of those calls.
``.ash.yaml`` and ``.ash/.ash_alpha_plugins.yaml`` each suppress them, one entry per
call, pinned to the line the call starts on, so a new call that passes a ``shell``
keyword anywhere else in either file still reports. The two files run different
self-scan legs and a suppression list is not inherited from one to the other, so
both carry the same pins.

A pin names a line, and a line moves with the code above it. After such an edit the
entry would sit on a line that is no longer that call: the finding reports again and
the entry suppresses nothing.

What this checks
----------------
* Each config holds one B604 pin for each call in those two modules that passes a
  ``shell`` keyword, fourteen in all. The calls are found by parsing the modules as
  they stand, so a call added or removed there fails until the pins follow.
* Each pin covers one line, and its reason cites that line as ``path:line``.
* The line a pin names is the first line of a call that passes a ``shell`` keyword.
* The two configs carry the same pins, with the same reasons.
"""

import ast
from functools import cache
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
import yaml

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIGS = (".ash.yaml", ".ash/.ash_alpha_plugins.yaml")
CODE_ROOTS = ("automated_security_helper/", "scripts/")
MODULES = (
    "automated_security_helper/base/support_register.py",
    "scripts/_matrix_modes.py",
)


@cache
def _entries(config: str) -> List[Dict[str, Any]]:
    text = (REPO_ROOT / config).read_text(encoding="utf-8")
    document = yaml.safe_load(text) or {}
    return (document.get("global_settings") or {}).get("suppressions") or []


def _select_pins(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The B604 entries pinned to lines of product or script code."""
    return [
        entry
        for entry in entries
        if str(entry.get("rule_id") or "").upper() == "B604"
        and entry.get("line_start") is not None
        and str(entry.get("path") or "").startswith(CODE_ROOTS)
    ]


def shell_call_lines(source: str) -> List[int]:
    """The first line of each call in ``source`` that passes a ``shell`` keyword."""
    lines = set()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        if any(keyword.arg == "shell" for keyword in node.keywords):
            lines.add(node.lineno)
    return sorted(lines)


def _calls_with_a_shell_keyword() -> List[Tuple[str, int]]:
    """Each (module, first line) of a call that passes a ``shell`` keyword."""
    found = []
    for path in MODULES:
        source = (REPO_ROOT / path).read_text(encoding="utf-8")
        found.extend((path, line) for line in shell_call_lines(source))
    return sorted(found)


def _pinned(config: str) -> List[Tuple[str, int]]:
    pins = _select_pins(_entries(config))
    return sorted((entry["path"], entry["line_start"]) for entry in pins)


def _claims(config: str) -> List[Tuple[Any, ...]]:
    """Each pin as (path, line_start, line_end, reason), in a fixed order."""
    claims = [
        (
            entry["path"],
            entry["line_start"],
            entry.get("line_end"),
            entry.get("reason"),
        )
        for entry in _select_pins(_entries(config))
    ]
    return sorted(claims, key=str)


@pytest.mark.parametrize("config", CONFIGS)
def test_each_config_pins_each_call_with_a_shell_keyword(config: str) -> None:
    expected = _calls_with_a_shell_keyword()
    assert expected, "the two modules hold no call that passes a shell keyword"
    assert _pinned(config) == expected, (
        f"{config}: the B604 pins on product and script code must be one per call "
        f"that passes a shell keyword, each on its first line: {expected}. A module "
        "moved under a pin, or a call was added or removed; move the pins in both "
        "configs."
    )


@pytest.mark.parametrize("config", CONFIGS)
def test_each_config_carries_fourteen_pins(config: str) -> None:
    assert len(_pinned(config)) == 14


@pytest.mark.parametrize("config", CONFIGS)
def test_each_pin_covers_one_line_and_cites_it(config: str) -> None:
    pins = _select_pins(_entries(config))
    assert pins, f"{config} carries no B604 pin on product or script code"
    for entry in pins:
        where = f"{entry['path']}:{entry['line_start']}"
        assert entry.get("line_end") == entry["line_start"], where
        assert where in str(entry.get("reason") or ""), where


@pytest.mark.parametrize("config", CONFIGS)
def test_each_pin_names_the_first_line_of_a_call_with_a_shell_keyword(
    config: str,
) -> None:
    pins = _select_pins(_entries(config))
    assert pins, f"{config} carries no B604 pin on product or script code"
    for entry in pins:
        source = (REPO_ROOT / entry["path"]).read_text(encoding="utf-8")
        lines = shell_call_lines(source)
        assert entry["line_start"] in lines, (
            f"{config}: {entry['path']} has calls that pass a shell keyword on "
            f"lines {lines}, not {entry['line_start']}. The module moved under the "
            "pin; set line_start and line_end to the call."
        )


def test_the_two_configs_carry_the_same_pins() -> None:
    default = _claims(CONFIGS[0])
    alpha = _claims(CONFIGS[1])
    assert default, f"{CONFIGS[0]} carries no B604 pin on product or script code"
    assert default == alpha, (
        f"{CONFIGS[0]} and {CONFIGS[1]} must carry the same B604 pins on product "
        "and script code, with the same reasons"
    )


# Controls: the readers above, fed input whose answer is known.


@pytest.mark.parametrize(
    "source,expected",
    [
        ("f(shell=True)\n", [1]),
        ("x = f(\n    a,\n    shell='bash',\n)\n", [1]),
        ("_W = (\n    f(shell='x'),\n)\n", [2]),
        ("outer(\n    inner(shell='x'),\n)\n", [2]),
        ("outer(shell='x', inner=g(shell='y'))\n", [1]),
        ("a.b(shell=1)\n", [1]),
        ("f(a, b)\n", []),
        ("f(**{'shell': 1})\n", []),
        ("def f(shell=False):\n    return shell\n", []),
        ("# f(shell=True)\nx = 'f(shell=True)'\n", []),
    ],
)
def test_the_call_reader_finds_each_call_that_passes_a_shell_keyword(
    source: str, expected: List[int]
) -> None:
    assert shell_call_lines(source) == expected


def test_the_selector_reads_b604_line_pins_on_product_and_script_code_only() -> None:
    planted = [
        {"rule_id": "B604", "path": "scripts/a.py", "line_start": 3},
        {
            "rule_id": "b604",
            "path": "automated_security_helper/a.py",
            "line_start": 4,
        },
    ]
    left_out = [
        {"rule_id": "B604", "path": "tests/a.py"},
        {"rule_id": "B604", "path": "tests/a.py", "line_start": 3},
        {"rule_id": "B604", "path": "scripts/a.py"},
        {"rule_id": "B603", "path": "scripts/a.py", "line_start": 3},
        {"rule_id": "B604", "path": "scripts/a.py", "symbol": "f"},
    ]
    assert _select_pins(planted + left_out) == planted
