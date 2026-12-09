# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""One reading of the Python bound a pin's marker is held to.

A pin's ``python_marker`` keeps its package off the interpreters the scanner cannot run
on, so it has to agree with the interpreter request the installer hands to ``uv`` for
the scanner. Each check of a marker therefore reads a bound the same way: the smallest
strict upper bound in the text, compared as numbers, taken from the request the
installer derives (the PIN rows that apply to the scanner's tool constraint, combined)
and not from every row the scanner declares. Readers that differ give different
answers for the same scanner: one row that applies (``<3.14``) beside a stale row for
older tool versions (``<3.11``) is one bound, not two, and ``>=3.10,<3.15,<3.14`` is
bounded at 3.14, not at the first ``<`` in it.
"""

from __future__ import annotations

import re
from typing import Optional

from automated_security_helper.base import scanner_operational_facets as opsf


def python_upper_bound(text: str) -> Optional[str]:
    """The ``X.Y`` of the smallest ``<X.Y`` bound in *text*, written as a request
    (``>=3.10,<3.14``) or as a marker (``python_version < '3.14'``); the bounds are
    compared as numbers. None when the text has no strict upper bound."""
    bounds = [
        (int(major), int(minor))
        for major, minor in re.findall(r"(?<![<>=!~])<\s*'?(\d+)\.(\d+)", text)
    ]
    if not bounds:
        return None
    major, minor = min(bounds)
    return f"{major}.{minor}"


def pin_row(request: str, tool_versions: str = "") -> opsf.RuntimeCompatRow:
    """A PIN row asking for the interpreter *request* on the tool versions it names."""
    return opsf.RuntimeCompatRow(
        runtime=opsf.RuntimeName.PYTHON,
        tool_versions=tool_versions,
        runtime_request=request,
        resolution=opsf.CompatResolution.PIN,
        reason="a planted row",
    )


def derived_python_bound(
    facet: opsf.RuntimeCompatFacet, constraint: Optional[str]
) -> Optional[str]:
    """The upper bound of the interpreter request a scanner with the compatibility
    rows *facet* and the tool constraint *constraint* hands to ``uv``: the request the
    installer derives, read for its smallest bound."""
    request = facet.pin_request(opsf.RuntimeName.PYTHON, constraint)
    return python_upper_bound(request or "")


def python_bounds_for(
    facet: opsf.RuntimeCompatFacet, constraint: Optional[str]
) -> frozenset[Optional[str]]:
    """The bound :func:`derived_python_bound` reads, as the set a marker's bound is
    compared with: empty when the derived request has no strict upper bound."""
    bound = derived_python_bound(facet, constraint)
    return frozenset() if bound is None else frozenset({bound})
