# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A support level or path group the report tables do not name never stops a report.

``SupportNotice`` allows only the levels and path groups its types name, so a notice the
model validated always has ones a report names. An unnamed one can still arrive: the
register can gain a word before the report tables do, and a notice built with
``model_construct`` is never validated. The tables must name exactly what the model's
types allow (the emitter checks it when it is imported, so a word the register gains
fails every test run), a level they do not name prints as its own text and is listed
after the named levels, and a way out in a group they do not name is kept, under "Other
upgrade paths", after the two named groups.
"""

import html
from typing import get_args

import pytest

from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.models.asharp_model import (
    SupportLevelText,
    SupportNotice,
    UpgradePathGroupText,
    UpgradePathNotice,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters import (
    report_content_emitter as emitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.html_reporter import (
    HtmlReporter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
    MarkdownReporter,
    MarkdownReporterConfig,
    MarkdownReporterConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.text_reporter import (
    TextReporter,
    TextReporterConfig,
    TextReporterConfigOptions,
)
from tests.unit.reporters._support_notice_report_helpers import (
    clean_model,
    cpu_notice,
    polyfill_notice,
    sandbox_notice,
)

pytestmark = pytest.mark.unit

UNNAMED_LEVEL = "retired"
UNNAMED_GROUP = "another-planet"
FUTURE_MESSAGE = (
    "A later release of ASH records this configuration in words this release has "
    "no table for."
)
FUTURE_FOUND = "The results name a level and a group that this release does not know."
NAMED_WAY_OUT = "Run ASH on a machine this release knows about."
UNNAMED_WAY_OUT = "Use the way out a later release of ASH names."
DOCS_LINK = f"{ASH_DOCS_URL}/how-to/supported-configurations/#a-later-row"
ON_THIS_MACHINE = "Upgrade paths on this machine"
OTHER_PATHS = "Other upgrade paths"

#: A level that holds markup and a control character, as a results file could.
HOSTILE_LEVEL = "<b>x</b>\x1b[31m"

HTML_SECTION_OPEN = '<div class="notice"><h3>Configuration support</h3>'

#: Exactly what the Markdown report writes for the notice of ``_unvalidated_notice``.
MARKDOWN_BLOCK = "\n".join(
    [
        f"- **{UNNAMED_LEVEL}:** {FUTURE_MESSAGE}",
        f"  - Found: {FUTURE_FOUND}",
        f"  - {ON_THIS_MACHINE}:",
        f"    - {NAMED_WAY_OUT}",
        f"  - {OTHER_PATHS}:",
        f"    - {UNNAMED_WAY_OUT}",
        f"  - [Details]({DOCS_LINK})",
    ]
)

#: Exactly the lines the text report writes for it.
TEXT_BLOCK = "\n".join(
    [
        f"- [{UNNAMED_LEVEL.upper()}] {FUTURE_MESSAGE}",
        f"    Found: {FUTURE_FOUND}",
        f"    {ON_THIS_MACHINE}:",
        f"      - {NAMED_WAY_OUT}",
        f"    {OTHER_PATHS}:",
        f"      - {UNNAMED_WAY_OUT}",
        f"    Details: {DOCS_LINK}",
    ]
)


def _way_out(path_id, group, kind, summary):
    return UpgradePathNotice.model_construct(
        id=path_id,
        group=group,
        kind=kind,
        summary=summary,
        docs=f"how-to/supported-configurations.md#{path_id}",
    )


def _unvalidated_notice(**changes):
    """A notice no validation ran for, with a level and a path group no table names."""
    fields = {
        "id": "host.future.row",
        "scope": "ash",
        "dimension": "future",
        "level": UNNAMED_LEVEL,
        "behavior": "continues",
        "message": FUTURE_MESSAGE,
        "found": FUTURE_FOUND,
        "facts": {},
        "raised": "start",
        "docs": "how-to/supported-configurations.md#a-later-row",
        "paths": [
            _way_out("newer-machine", "this-machine", "same-os", NAMED_WAY_OUT),
            _way_out("later-host", UNNAMED_GROUP, "other-host", UNNAMED_WAY_OUT),
        ],
    }
    fields.update(changes)
    return SupportNotice.model_construct(**fields)


def _model(*notices):
    model = clean_model()
    model.metadata.support_notices = list(notices)
    return model


def _summary(model):
    return emitter.ReportContentEmitter(
        model, human_presentation=True
    ).get_scan_summary()


def _html(model, context):
    return HtmlReporter(context=context).report(model)


def _markdown(model, context):
    config = MarkdownReporterConfig(options=MarkdownReporterConfigOptions())
    return MarkdownReporter(context=context, config=config).report(model)


def _text(model, context):
    config = TextReporterConfig(options=TextReporterConfigOptions())
    return TextReporter(context=context, config=config).report(model)


def _html_section(report):
    """The "Configuration support" notice, from its heading to the end of its div."""
    start = report.index(HTML_SECTION_OPEN)
    return report[start : report.index("</div>", start) + len("</div>")]


def _refuse(table, named, declared):
    emitter._refuse_a_table_that_lags(table, named, "SupportLevelText", declared)


class TestTheTablesNameWhatTheModelAllows:
    def test_every_level_has_a_label(self):
        labelled = sorted(emitter.SUPPORT_LEVEL_LABELS)

        assert labelled == sorted(get_args(SupportLevelText))

    def test_the_worst_first_order_names_each_level_once(self):
        ordered = sorted(emitter.SUPPORT_LEVELS_WORST_FIRST)

        assert ordered == sorted(get_args(SupportLevelText))

    def test_the_worst_first_order_is_the_order_reports_list_in(self):
        assert emitter.SUPPORT_LEVELS_WORST_FIRST == (
            "unsupported",
            "degraded",
            "polyfilled",
        )

    def test_every_path_group_has_a_row_key(self):
        keyed = sorted(emitter._SUPPORT_PATH_GROUP_KEYS)

        assert keyed == sorted(get_args(UpgradePathGroupText))

    def test_every_row_key_has_a_heading(self):
        headed = sorted(key for key, _ in emitter.SUPPORT_PATH_GROUPS)

        assert headed == sorted(emitter._SUPPORT_PATH_GROUP_KEYS.values())


class TestTheImportTimeCheck:
    def test_a_word_the_table_lacks_is_refused_with_both_lists(self):
        with pytest.raises(RuntimeError) as refused:
            _refuse("A_TABLE", ["unsupported"], ["unsupported", "later"])

        message = str(refused.value)
        assert "A_TABLE" in message
        assert "SupportLevelText" in message
        assert "later" in message

    def test_a_word_the_model_lacks_is_refused(self):
        with pytest.raises(RuntimeError):
            _refuse("A_TABLE", ["unsupported", "extra"], ["unsupported"])

    def test_a_repeated_word_is_refused(self):
        with pytest.raises(RuntimeError):
            _refuse("A_TABLE", ["unsupported", "unsupported"], ["unsupported"])

    def test_the_same_words_in_another_order_are_accepted(self):
        assert _refuse("A_TABLE", ["b", "a"], ("a", "b")) is None


class TestAnUnnamedLevelAndGroup:
    def test_the_summary_keeps_the_row_whole(self):
        rows = _summary(_model(_unvalidated_notice()))["support_notices"]

        assert len(rows) == 1
        row = rows[0]
        assert row["level"] == UNNAMED_LEVEL
        assert row["message"] == FUTURE_MESSAGE
        assert row["this_machine"] == [NAMED_WAY_OUT]
        assert row["elsewhere"] == []
        assert row["other"] == [UNNAMED_WAY_OUT]

    def test_ways_out_in_several_unnamed_groups_share_one_list_in_order(self):
        paths = [
            _way_out("p1", "first-planet", "other-host", "First elsewhere."),
            _way_out("p2", "second-planet", "ci-runner", "Second elsewhere."),
        ]

        row = _summary(_model(_unvalidated_notice(paths=paths)))["support_notices"][0]

        assert row["other"] == ["First elsewhere.", "Second elsewhere."]
        assert row["this_machine"] == []

    def test_a_row_has_no_other_list_when_every_group_is_named(self):
        row = _summary(_model(cpu_notice()))["support_notices"][0]

        assert "other" not in row

    def test_an_unnamed_level_is_listed_after_the_named_ones_in_recorded_order(self):
        model = _model(
            _unvalidated_notice(paths=[]),
            _unvalidated_notice(id="host.future.second", level="superseded", paths=[]),
            polyfill_notice(),
            sandbox_notice(),
            cpu_notice(),
        )

        ids = [row["id"] for row in _summary(model)["support_notices"]]

        assert ids == [
            "host.cpu.below-polars-runtime",
            "host.sandbox.landlock-below-6",
            "scanner.guarddog.sandbox-replaced",
            "host.future.row",
            "host.future.second",
        ]

    @pytest.mark.filterwarnings("ignore::UserWarning")
    def test_the_html_report_lists_the_notice(self, test_plugin_context):
        report = _html(_model(_unvalidated_notice()), test_plugin_context)

        section = _html_section(report)

        heading = f"<strong>{UNNAMED_LEVEL}:</strong> {html.escape(FUTURE_MESSAGE)}"
        assert heading in section
        for text in (
            FUTURE_FOUND,
            NAMED_WAY_OUT,
            UNNAMED_WAY_OUT,
            ON_THIS_MACHINE,
            OTHER_PATHS,
        ):
            assert html.escape(text) in section, text
        assert section.index(ON_THIS_MACHINE) < section.index(OTHER_PATHS)
        assert f'<a href="{DOCS_LINK}">Details</a>' in section

    def test_the_markdown_report_lists_the_notice(self, test_plugin_context):
        report = _markdown(_model(_unvalidated_notice()), test_plugin_context)

        assert MARKDOWN_BLOCK in report

    def test_the_text_report_lists_the_notice(self, test_plugin_context):
        report = _text(_model(_unvalidated_notice()), test_plugin_context)

        assert TEXT_BLOCK in report

    @pytest.mark.filterwarnings("ignore::UserWarning")
    def test_an_unnamed_group_alone_is_listed_under_its_plain_heading(
        self, test_plugin_context
    ):
        paths = [_way_out("later-host", UNNAMED_GROUP, "other-host", UNNAMED_WAY_OUT)]
        model = _model(_unvalidated_notice(level="degraded", paths=paths))

        section = _html_section(_html(model, test_plugin_context))
        text = _text(model, test_plugin_context)

        assert html.escape(OTHER_PATHS) in section
        assert html.escape(UNNAMED_WAY_OUT) in section
        assert ON_THIS_MACHINE not in section
        assert f"    {OTHER_PATHS}:" in text.splitlines()
        assert f"      - {UNNAMED_WAY_OUT}" in text.splitlines()
        assert f"    {ON_THIS_MACHINE}:" not in text.splitlines()

    @pytest.mark.filterwarnings("ignore::UserWarning")
    def test_an_unnamed_level_is_shown_and_never_obeyed(self, test_plugin_context):
        model = _model(_unvalidated_notice(level=HOSTILE_LEVEL, paths=[]))

        section = _html_section(_html(model, test_plugin_context))
        text = _text(model, test_plugin_context)

        assert "<b>x</b>" not in section
        assert "&lt;b&gt;x&lt;/b&gt;" in section
        assert "\x1b" not in section
        assert "\x1b" not in text
