# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The support notice results test defines no emitter of its own.

Why this exists
---------------
``tests/unit/core/test_support_notices_reach_the_results.py`` runs the support notice
sink under an emitter in every case, and the emitter is the shared ``Recorder`` of
``tests/utils/planted_child_host.py``. ``Recorder`` keeps what the sink writes, in the
order it was written: a case that reads the results leaves it unread, and the case
that counts what a run printed reads ``Recorder.texts("log")``. The sink calls three
methods on its emitter, ``stderr``, ``log_file`` and ``log``, and ``Recorder`` is
where tests have them. A double of the same three methods in the test file is a
second copy of that contract, kept in step with the sink by hand.

This reads that one file and refuses a class in it, at module level or nested, that
is an emitter of its own: a class named ``Silent`` or ``Counting``, or a class of
any other name that defines ``stderr``, ``log`` and ``log_file`` together. It reads
classes only, so a double built from a mock or a namespace is not seen. Other test
files keep their own doubles, and this does not read them. A file that is missing or
does not parse fails the check, so it cannot pass by reading nothing.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
RESULTS_TEST = REPO_ROOT / "tests/unit/core/test_support_notices_reach_the_results.py"

#: The names the results test's emitter doubles go by.
LOCAL_DOUBLES = frozenset({"Silent", "Counting"})
#: The methods the sink calls on its emitter (``core/support_notices.py``).
EMITTER_METHODS = frozenset({"stderr", "log", "log_file"})

#: A pair named for the two doubles, the second built on the first.
THE_PAIR = """\
class Silent:
    def stderr(self, text):
        pass

    def log(self, level, text):
        pass

    def log_file(self, level, text):
        pass


class Counting(Silent):
    def log(self, level, text):
        pass
"""

#: The two names again, nested in a function and in a class.
NESTED = """\
def a_helper():
    class Silent:
        pass


class TestSomething:
    class Counting:
        pass
"""

#: A class of another name that defines all three methods.
ANOTHER_NAME = """\
class Quiet:
    def stderr(self, text):
        pass

    def log(self, level, text):
        pass

    def log_file(self, level, text):
        pass
"""

#: A name in a comment and in a string, and a class whose name holds one of them.
TEXT_AND_A_LONGER_NAME = """\
# class Silent:
NOTE = "class Counting: is only text"


class TestSilent:
    pass
"""

#: Two of the three methods.
SOME_OF_THE_METHODS = """\
class Probe:
    def stderr(self, text):
        pass

    def log(self, level, text):
        pass
"""

#: The shared double, and a class that adds one method to it.
BUILT_ON_THE_SHARED_ONE = """\
from tests.utils.planted_child_host import Recorder


class Tally(Recorder):
    def log(self, level, text):
        pass
"""


def classes_of(source: str, filename: str = "<source>") -> list[ast.ClassDef]:
    """Every class in *source*, at module level or nested.

    A source that does not parse raises ``SyntaxError``, so an unreadable file is never
    an empty answer.
    """
    tree = ast.parse(source, filename=filename)
    return [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]


def local_emitters(source: str, filename: str = "<source>") -> list[str]:
    """Each class in *source* that is an emitter of its own, in source order.

    A finding reads ``<line> class <name>``; a class that is an emitter only by what it
    defines says so after its name.
    """
    found = []
    for node in classes_of(source, filename):
        defined = {
            member.name
            for member in node.body
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        if node.name in LOCAL_DOUBLES:
            found.append((node.lineno, f"class {node.name}"))
        elif EMITTER_METHODS <= defined:
            shape = "defines stderr, log and log_file"
            found.append((node.lineno, f"class {node.name} ({shape})"))
    return [f"{line} {what}" for line, what in sorted(found)]


def line_of(source: str, text: str) -> int:
    """The line, counting from 1, of the first line of *source* that is *text*."""
    return source.splitlines().index(text) + 1


class TestWhatIsRefused:
    def test_a_class_named_silent_or_counting(self):
        found = local_emitters(THE_PAIR)

        silent = line_of(THE_PAIR, "class Silent:")
        counting = line_of(THE_PAIR, "class Counting(Silent):")
        assert found == [f"{silent} class Silent", f"{counting} class Counting"]

    def test_a_class_nested_in_a_function_or_in_a_class(self):
        found = local_emitters(NESTED)

        silent = line_of(NESTED, "    class Silent:")
        counting = line_of(NESTED, "    class Counting:")
        assert found == [f"{silent} class Silent", f"{counting} class Counting"]

    def test_a_class_of_another_name_that_defines_all_three_methods(self):
        found = local_emitters(ANOTHER_NAME)

        assert found == ["1 class Quiet (defines stderr, log and log_file)"]


class TestWhatIsLeftAlone:
    def test_a_name_in_text_or_inside_a_longer_name(self):
        assert local_emitters(TEXT_AND_A_LONGER_NAME) == []

    def test_a_class_that_defines_some_of_the_methods(self):
        assert local_emitters(SOME_OF_THE_METHODS) == []

    def test_the_shared_double_and_a_class_built_on_it(self):
        assert local_emitters(BUILT_ON_THE_SHARED_ONE) == []


class TestAnUnreadableSource:
    def test_a_source_that_does_not_parse_is_not_an_empty_answer(self):
        with pytest.raises(SyntaxError):
            local_emitters("class (:\n")


class TestTheResultsTest:
    def test_it_defines_no_emitter_of_its_own(self):
        relative = RESULTS_TEST.relative_to(REPO_ROOT).as_posix()
        assert RESULTS_TEST.is_file(), f"{relative} is not there"

        text = RESULTS_TEST.read_text(encoding="utf-8")
        found = local_emitters(text, relative)

        where = "; ".join(f"{relative}:{entry}" for entry in found)
        assert found == [], (
            f"{relative} defines an emitter of its own; take it from "
            f"tests.utils.planted_child_host.Recorder: {where}"
        )

    def test_the_read_reaches_the_classes_of_the_file(self):
        """Control: an empty answer above is not an empty read."""
        text = RESULTS_TEST.read_text(encoding="utf-8")

        names = [node.name for node in classes_of(text)]

        assert any(name.startswith("Test") for name in names), names
