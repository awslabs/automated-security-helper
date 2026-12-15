import csv
import json
from collections.abc import Mapping, Sequence
from io import StringIO
from typing import Any, Literal, TYPE_CHECKING

if TYPE_CHECKING:
    import polars as pl

    from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.base.options import ReporterOptionsBase
from automated_security_helper.base.reporter_plugin import (
    ReporterPluginBase,
    ReporterPluginConfigBase,
    ReporterWorkspaceBehaviour,
)
from automated_security_helper.models.workspace import SkippedProject, is_workspace_scan
from automated_security_helper.plugin_modules.ash_builtin.reporters.workspace_skipped_rows import (
    skipped_project_detail,
    skipped_projects,
)
from automated_security_helper.plugins.decorators import ash_reporter_plugin
from automated_security_helper.utils.finding_clusters import (
    ANNOTATION_COLUMNS,
    annotate_enabled,
    annotation_values,
    assign_clusters_by_project,
)
from automated_security_helper.utils.frame_text import unwire, wire, wire_cell
from automated_security_helper.utils.terminal_text import (
    NAMED_HASH_COMMAND,
    commands_broken,
)

#: The columns whose text is JSON: ``tags``, ``properties``, ``references`` and
#: ``raw_data`` hold the JSON of the finding's own value (``json.dumps``, and the
#: result's ``model_dump_json`` for ``raw_data``), and the optional
#: ``duplicate_sources`` annotation holds one too. A cell of one of them breaks a CI
#: command form as JSON, so it still parses.
JSON_COLUMNS = frozenset(
    {"tags", "properties", "references", "raw_data", "duplicate_sources"}
)

#: JSON's unicode escape for the number sign, a backslash and "u0023", built from
#: two parts so that no source file holds the escape itself.
_JSON_NUMBER_SIGN = "\\" + "u0023"

#: JSON's unicode escapes for the three characters beyond ASCII that end a line for
#: ``str.splitlines`` and that a JSON serializer may leave raw: NEL (U+0085), the line
#: separator (U+2028) and the paragraph separator (U+2029). Each is a backslash and
#: "u" with four hex digits, built from parts like the number-sign escape.
_JSON_LINE_END_ESCAPES = {
    0x85: chr(92) + "u0085",
    0x2028: chr(92) + "u2028",
    0x2029: chr(92) + "u2029",
}


def _json_commands_broken(text: str) -> str:
    """*text*, which is JSON text, with each CI command form broken as JSON.

    The number sign :func:`commands_broken` replaces is written as JSON's own
    unicode escape, so the text still parses, to the value it had, and holds no
    "##name[" form. The backslashes before it stay as they are: in JSON text they
    are pairs, each an escaped backslash, and the escape put in after them reads
    as an escape of its own.

    JSON text can still hold a line end: ``model_dump_json``, which writes
    ``raw_data``, leaves NEL, the line separator and the paragraph separator raw,
    and a "::" after one starts a line for a reader that splits lines at them. Each
    is written as JSON's own unicode escape as well, so no line start is left in
    the text and it still parses to the value it had. :func:`commands_broken` then
    runs on the result. It leaves JSON text as it is, and breaks a value of a JSON
    column that is not JSON text as it breaks any other cell.
    """
    text = text.translate(_JSON_LINE_END_ESCAPES)
    text = NAMED_HASH_COMMAND.sub(
        lambda match: match.group(1) + _JSON_NUMBER_SIGN, text
    )
    return commands_broken(text)


#: The verdict column, written after the model's own fields: whether the row
#: states a finding (``FlatVulnerability.is_finding``, a property no dump holds).
IS_FINDING_COLUMN = "is_finding"

#: The workspace-mode column header. First rather than appended, because a
#: spreadsheet consumer sorts and filters on the leftmost columns and the project
#: is the coarsest grouping a workspace report has.
PROJECT_COLUMN = "workspace_project"

#: Qualifies what a row IS. Second, directly after the project, so the two columns
#: a workspace consumer groups and filters on sit together at the left edge.
#: Workspace-only, for the same reason ``PROJECT_COLUMN`` is -- see the class
#: docstring. Named on the module so a consumer's schema and a test can both refer
#: to it without spelling the string twice.
ROW_TYPE_COLUMN = "workspace_row_type"

#: The row is a finding, as every row in this format has always been.
FINDING_ROW_TYPE = "finding"

#: The row stands for a project that was never scanned, not for a finding. See
#: ``workspace_skipped_rows`` for why such a row is emitted at all.
SKIPPED_PROJECT_ROW_TYPE = "skipped-project"

#: The prefix on a project row's ``id``. A consumer that keys rows by ``id`` needs
#: one, and prefixing it makes the value self-describing rather than a plausible
#: finding identifier. Deterministic, so the same skip on a re-run is the same row.
SKIPPED_PROJECT_ID_PREFIX = "ash-workspace-skipped-project:"

#: The characters a spreadsheet reads as the start of a formula, or as a
#: field-splitting control, when a CSV cell begins with one.
_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")


def spreadsheet_safe(value: Any) -> Any:
    """*value* with a leading formula character neutralized by a quote prefix,
    and each CI command form in it broken.

    Every text cell of this report is repository- or scanner-derived: a code
    snippet, a finding's message, a file path, a rule title. Written verbatim, a
    cell beginning with ``=``, ``+``, ``-`` or ``@`` is evaluated as a formula by
    the spreadsheet the format targets (CSV injection), so a snippet such as
    ``=HYPERLINK(...)`` in a scanned file ran in the reviewer's sheet. A single
    quote in front makes the cell text in every spreadsheet and leaves a
    programmatic consumer one leading character to strip. Only strings are
    touched; a number stays a number.

    A field holding a line break is written by ``csv`` as a quoted field that
    spans physical lines, each line of the file after the first starting with the
    text after the break. Printed to a CI log, a line starting with ``::`` is a
    GitHub Actions workflow command and a ``##name[`` form anywhere is an Azure
    Pipelines or TeamCity one, so a snippet such as ``x\\n::add-mask::...`` in a
    scanned file was a command in the log. The YAML report writes such a value
    on one line (utils/report_yaml.py); CSV has no escape for a line break, so
    the forms themselves are broken the way the console shows them
    (``utils.terminal_text.commands_broken``: ``\\x3a`` for the first colon of a
    line-start ``::``, ``\\x23`` for the first "#" of a ``##name[``). A field
    without such a form is written as it was.
    """
    if isinstance(value, str):
        value = commands_broken(value)
        if value.startswith(_FORMULA_LEADS):
            return "'" + value
    return value


def cell_frame(
    rows: Sequence[Mapping[str, Any]], fields: Sequence[str]
) -> "pl.DataFrame":
    """The finding rows of the report as a frame of cells: one row per finding in
    *rows*' order, one String column per entry of *fields* in *fields*' order,
    every cell the text :func:`spreadsheet_safe` and ``csv`` would have written
    (held through :func:`~automated_security_helper.utils.frame_text.wire`, which
    ``unwire`` undoes, so a path with a lone surrogate comes back as it went in),
    except that a cell of a JSON column has its CI command forms broken as JSON, and
    the line ends JSON leaves raw written as JSON escapes.

    What is a projection and is one here: picking each column out of each finding
    by name (a key a finding lacks is an empty cell), the workspace row-type
    column as a constant, the empty cell for null, and the quote in front of a
    text cell that begins with a formula character.

    What stays Python, because it is honestly per cell: how a cell is written as
    text (``str()`` of an int, a bool or anything else the dump holds, which is
    ``True`` and not the ``true`` a polars cast gives), and the CI command break,
    whose pattern needs look-behind and a replacement function, neither of which a
    polars (Rust) regex has. A column of :data:`JSON_COLUMNS` is broken as JSON
    (:func:`_json_commands_broken`), so its cell still parses. The break is made on
    the text before it is wired:
    wired text is Latin-1 of the UTF-8 bytes, where a regex's notion of whitespace
    is another text's. Both fill two columns per field, ``text`` for a ``str`` cell
    (the only kind the quote applies to; ``-3`` stays a number) and ``other`` for
    any other value, and the frame decides which one a cell is written from.
    """
    import polars as pl

    texts: dict[str, list[str | None]] = {}
    others: dict[str, list[str | None]] = {}
    for index, field in enumerate(fields):
        if field == ROW_TYPE_COLUMN:
            continue
        # A cell that holds JSON breaks a CI command form as JSON and writes its
        # line ends as JSON escapes, so it still parses to the value it had; every
        # other cell is broken as it always was.
        broken = _json_commands_broken if field in JSON_COLUMNS else commands_broken
        text_cells: list[str | None] = []
        other_cells: list[str | None] = []
        for row in rows:
            # .get rather than [], because the header is assembled from the first
            # finding's keys plus the project column. A later finding missing a
            # key -- or a project column added to the header of a scan whose
            # findings predate it -- would otherwise raise a KeyError and lose
            # the whole report rather than one cell.
            value = row.get(field)
            if isinstance(value, str):
                text_cells.append(wire(broken(value)))
                other_cells.append(None)
            else:
                text_cells.append(None)
                other_cells.append(wire_cell(value))
        texts[f"t{index}"] = text_cells
        others[f"o{index}"] = other_cells
    frame = pl.DataFrame(
        {**texts, **others},
        schema=dict.fromkeys((*texts, *others), pl.String),
    )

    leads = list(_FORMULA_LEADS)
    cells = []
    for index, field in enumerate(fields):
        if field == ROW_TYPE_COLUMN:
            # Stated rather than left blank. A blank cell is ambiguous with a
            # value the producer failed to write, so a consumer cannot tell "this
            # is a finding" from "something went wrong here" -- and the filter
            # would have to be a negation, which silently admits any future row
            # type nobody taught it about.
            cells.append(pl.lit(FINDING_ROW_TYPE).alias(f"c{index}"))
            continue
        text = pl.col(f"t{index}")
        cells.append(
            pl.coalesce(
                pl.when(pl.any_horizontal(*(text.str.starts_with(c) for c in leads)))
                .then(pl.concat_str([pl.lit("'"), text]))
                .otherwise(text),
                pl.col(f"o{index}"),
                pl.lit(""),
            ).alias(f"c{index}")
        )
    return frame.select(cells)


class CSVReporterConfigOptions(ReporterOptionsBase):
    pass


class CSVReporterConfig(ReporterPluginConfigBase):
    name: Literal["csv"] = "csv"
    extension: str = "csv"
    enabled: bool = True
    options: CSVReporterConfigOptions = CSVReporterConfigOptions()


@ash_reporter_plugin
class CsvReporter(ReporterPluginBase[CSVReporterConfig]):
    """Formats results as CSV.

    Workspace mode: one merged artefact with a leading ``workspace_project``
    column. A row is one finding either way, so N projects are N groups of rows
    rather than a different document -- which is exactly what a spreadsheet or a
    ``pandas.read_csv`` consumer wants.

    The column is emitted only when the model is a workspace scan. Emitting it
    unconditionally would add an always-empty column to every single-directory
    CSV, and a consumer that indexes by column *position* rather than by header
    would silently read the wrong field from then on.

    A skipped project has no findings and so would have no rows at all, which
    reads exactly like a project that came back clean. Workspace mode therefore
    also emits one row per skipped project, qualified by a second workspace-only
    column, ``workspace_row_type``: ``finding`` for every ordinary row and
    ``skipped-project`` for these. Both values are explicit so the filter can be
    written either way round, and the project row's ``severity`` cell is left blank
    so a consumer that groups by severity and never reads the row type still does
    not acquire a phantom finding. ``workspace_skipped_rows`` carries the full
    argument, including why the same problem is solved differently in junitxml and
    ocsf.

    The finding rows are projected as a frame (:func:`cell_frame`); what stays
    Python is what is per cell by nature -- how a value is written as text, the
    CI command break (a look-behind pattern with a replacement function), the
    skipped-project rows (a handful of fixed-shape rows, not one per finding) and
    the ``csv`` writing itself, which is I/O formatting.
    """

    workspace_behaviour = ReporterWorkspaceBehaviour.MERGED

    def model_post_init(self, context):
        if self.config is None:
            self.config = CSVReporterConfig()
        return super().model_post_init(context)

    @staticmethod
    def sarif_field_mappings() -> dict[str, str] | None:
        """
        Get mappings from SARIF fields to CSV column headers.

        The headers are ``FlatVulnerability``'s field names, which is what both
        forms of the report emit (see ``_header``). The mapping once named
        title-case headers ("Rule ID", "File Path") that no row of the CSV has
        carried since the header was derived from the model, so a consumer
        reading the mapping to find a column found none.

        Returns:
            Dict[str, str]: Dictionary mapping SARIF field paths to CSV column headers
        """
        return {
            "runs[].results[].ruleId": "rule_id",
            "runs[].results[].message.text": "description",
            "runs[].results[].level": "severity",
            "runs[].results[].locations[].physicalLocation.artifactLocation.uri": "file_path",
            "runs[].results[].locations[].physicalLocation.region.startLine": "line_start",
            "runs[].results[].locations[].physicalLocation.region.endLine": "line_end",
            "runs[].tool.driver.name": "scanner",
        }

    def report(self, model: "AshAggregatedResults") -> str:
        """Format ASH model as CSV string."""

        output = StringIO()
        # "\n", not csv's default "\r\n". The text is written to ash.csv through a
        # text-mode handle (utils/atomic_write.py), which translates "\n" into the
        # platform's line ending; the default terminator therefore reached a
        # Windows file as "\r\r\n", a blank line after every row to a spreadsheet.
        # With "\n" the file ends its rows in "\r\n" on Windows and "\n" elsewhere,
        # which every CSV reader accepts.
        writer = csv.writer(output, lineterminator="\n")

        # Whether to emit the project column at all. Read off the workspace block
        # rather than off the findings: a workspace whose projects all came back
        # clean has no findings to inspect, and its header must still declare the
        # column so a consumer's parser does not change shape run to run.
        is_workspace = is_workspace_scan(model)

        # Get flattened vulnerabilities
        flat_items = model.to_flat_vulnerabilities()
        # A python-mode dump: ``severity`` is the ``Severity`` member, a str
        # subclass that csv writes as its text. A yaml writer would refuse it
        # (pinned in tests/unit/models/
        # test_the_python_dump_of_a_finding_carries_a_severity_member.py).
        # The verdict follows the model's own fields and precedes the optional
        # columns below. It is a property of the row, so no dump holds it.
        flat_vulns = [
            {
                **item.model_dump(
                    exclude_defaults=False,
                    exclude_none=False,
                    exclude_unset=False,
                ),
                IS_FINDING_COLUMN: item.is_finding,
            }
            for item in flat_items
        ]

        # Opt-in duplicate annotation: three columns after every other column,
        # on every row (blank where a finding is in no cluster). Off, the header
        # and every row are byte-identical to what they have always been.
        annotated = annotate_enabled(model)
        if annotated:
            for dump, assigned in zip(
                flat_vulns, assign_clusters_by_project(flat_items), strict=True
            ):
                values = annotation_values(assigned)
                sources = values["duplicate_sources"]
                values["duplicate_sources"] = (
                    None
                    if sources is None
                    else json.dumps(sources, sort_keys=True, separators=(",", ":"))
                )
                dump.update(values)

        # The skipped projects, read before the early return below so that a
        # workspace whose scanned projects all came back clean still discloses
        # them. Appending these after that return would have made the
        # finding-less workspace -- the case where the artefact otherwise says
        # nothing at all -- the one case where the disclosure was lost.
        skipped = skipped_projects(model)

        if not flat_vulns:
            # No findings: the header alone, plus any project rows.
            fields = self._header(is_workspace, annotated)
            writer.writerow(fields)
            for entry in skipped:
                writer.writerow(self._skipped_project_row(fields, entry))
            return output.getvalue()

        # Get all field names from the first vulnerability
        fields = self._order(list(flat_vulns[0].keys()), is_workspace)

        # Write header row
        writer.writerow(fields)

        # Write data rows: the cells are projected as a frame, the file is
        # written from it row by row.
        if fields:
            for cells in cell_frame(flat_vulns, fields).iter_rows():
                writer.writerow([unwire(cell) for cell in cells])
        else:
            # A finding that dumped no field at all is one empty line, as ever.
            for _ in flat_vulns:
                writer.writerow([])

        for entry in skipped:
            writer.writerow(self._skipped_project_row(fields, entry))

        return output.getvalue()

    @staticmethod
    def _order(fields: list[str], is_workspace: bool) -> list[str]:
        """*fields* with the workspace columns dropped or moved to the front.

        Shared by the populated and header-only paths so the two cannot disagree
        about column ORDER, while each keeps deriving the column SET from its own
        source -- ``flat_vulns[0].keys()`` for one and
        ``FlatVulnerability.model_fields`` for the other. Folding the sources
        together as well would have removed the drift
        ``test_the_header_only_form_matches_the_populated_header`` exists to catch,
        leaving a test that compares a function's output with itself.
        """
        if not is_workspace:
            # Dropped rather than never added, so that a single-directory CSV is
            # byte-identical to what it has always been. Leaving an always-empty
            # column in would shift every following column, and a consumer that
            # reads by position rather than by header would silently read the
            # wrong field from then on.
            return [
                field
                for field in fields
                if field not in (PROJECT_COLUMN, ROW_TYPE_COLUMN)
            ]
        # Leading, because a spreadsheet or pandas consumer groups and sorts
        # on the first columns and the project is the coarsest grouping a
        # workspace report has.
        return [PROJECT_COLUMN, ROW_TYPE_COLUMN] + [
            field for field in fields if field not in (PROJECT_COLUMN, ROW_TYPE_COLUMN)
        ]

    @staticmethod
    def _skipped_project_row(
        fields: Sequence[str], entry: SkippedProject
    ) -> list[object]:
        """One row standing for a project that was never scanned.

        Every cell not listed here is blank, and that is the point: ``severity``
        in particular, so a consumer that buckets by severity and never reads
        ``workspace_row_type`` gets no phantom INFO finding. ``scanner`` is blank
        for the same reason -- no scanner ran, and naming one would attribute the
        row to a tool that never saw the project.

        Built against *fields* rather than written as a fixed tuple so the row
        follows the header wherever the header goes; a column added to
        ``FlatVulnerability`` widens both together instead of shifting this row
        out of alignment with it.
        """
        values: dict[str, Any] = {
            PROJECT_COLUMN: entry.project,
            ROW_TYPE_COLUMN: SKIPPED_PROJECT_ROW_TYPE,
            "id": f"{SKIPPED_PROJECT_ID_PREFIX}{entry.project}",
            "title": f"Project '{entry.project}' was not scanned",
            "description": skipped_project_detail(entry),
        }
        return [spreadsheet_safe(values.get(field, "")) for field in fields]

    @staticmethod
    def _header(is_workspace: bool, annotated: bool = False) -> list[str]:
        """The header for a scan with no findings at all.

        Derived from ``FlatVulnerability``'s own field order rather than written
        out, so the empty form and the populated form cannot drift apart. The
        hardcoded list this replaced had already drifted: it spelled the columns
        in title case ("Rule ID") while the populated form emitted field names
        ("rule_id"), so a consumer parsing by header name worked against one form
        and not the other depending on whether the scan found anything.
        """
        from automated_security_helper.models.flat_vulnerability import (
            FlatVulnerability,
        )

        # Every model field, the image attribution columns included: a finding's
        # dump always carries them (None on a filesystem finding), because a
        # per-row omission gave a mixed report rows with different key sets, so
        # the empty form names the same columns the populated form writes.
        fields = [*FlatVulnerability.model_fields, IS_FINDING_COLUMN]
        if annotated:
            fields.extend(ANNOTATION_COLUMNS)
        return CsvReporter._order(fields, is_workspace)
