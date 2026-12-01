# Read scan results

A scan that runs to the end prints a summary table and writes its results to an output
directory. This page shows where the results go, how to read the table, and which file to
open for each task. [Output files](../reference/output-files.md) describes every file in detail.

## Where results land

ASH writes to `.ash/ash_output` under the directory it scans. Run from your project root,
that is `.ash/ash_output` in the current directory:

<!-- doctest: run expect-exit=2 -->
```bash
ash --scanners detect-secrets --no-progress
```

```bash
ls .ash/ash_output
```

<!-- doctest: output -->
```text
analysis
ash-ignore-report.txt
ash-scan-set-files-list.txt
ash.log
ash_aggregated_results.json
converted
reports
scanners
```

With `--source-dir`, the default moves with it: `ash --source-dir ../service` writes to
`../service/.ash/ash_output`. To write somewhere else, pass `--output-dir`, or set
`ASH_OUTPUT_DIR`. If you give the source directory itself as the output directory, ASH
writes to `.ash/ash_output` inside it instead.

<!-- doctest: run expect-exit=2 -->
```bash
ash --scanners detect-secrets --no-progress --output-dir build/ash-results
```

Things to know about the output directory:

- Each scan replaces the previous results. ASH empties `reports/`, `scanners/`,
  `converted/`, and `analysis/`, and removes the top-level results files, before it
  writes. Copy anything you want to keep. In local mode it does this only once it has
  accepted the command line and the configuration, so a scan refused with exit 5 or 3
  leaves the earlier results in place
  ([Output files](../reference/output-files.md#each-scan-replaces-the-last)).
- The default location is inside the scanned tree. Keep it out of version control:
  `ash config init` writes a `.ash/.gitignore` that ignores `ash_output*`.
- ASH refuses an output directory that is itself a symbolic link or a Windows junction,
  that is reached through one below the scanned directory (such as a linked `.ash`), or
  that has one at `reports/`, `scanners/`, `converted/`, `analysis/`, or a file ASH writes
  there, such as `ash.log`. The scan stops with exit code 3 before it writes anything.
  See [Output files](../reference/output-files.md#links).
- Reports contain source text. ASH masks secrets in finding messages, but the code
  snippets attached to findings are copied as they are, secrets included. Treat the
  output directory like the code it came from.

## Read the summary table

After the scan, ASH prints one row per scanner. This scan of a small project ran with
`--scanners bandit,cdk-nag,detect-secrets,grype` on a machine without grype: bandit
found an actionable finding, grype's tool was missing, cdk-nag had no CloudFormation
template to read, and semgrep was not selected (trimmed to four rows):

```text
                                                 ASH Scan Results Summary
┏━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━┳━━━━━━━━┳━━━━━┳━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━┓
┃ Scanner        ┃ Suppressed ┃ Critical ┃ High ┃ Medium ┃ Low ┃ Info ┃ Duration ┃ Actionable ┃ Result  ┃ Threshold       ┃
┡━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━╇━━━━━━━━╇━━━━━╇━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━┩
│ bandit         │ 0          │ 0        │ 1    │ 0      │ 2   │ 0    │ 889ms    │ 1          │ FAILED  │ MEDIUM (global) │
│ cdk-nag        │ 0          │ 0        │ 0    │ 0      │ 0   │ 0    │ <1ms     │ 0          │ SKIPPED │ MEDIUM (global) │
│ grype          │ 0          │ 0        │ 0    │ 0      │ 0   │ 0    │ <1ms     │ 0          │ MISSING │ MEDIUM (global) │
│ semgrep        │ 0          │ 0        │ 0    │ 0      │ 0   │ 0    │ <1ms     │ 0          │ SKIPPED │ MEDIUM (global) │
└────────────────┴────────────┴──────────┴──────┴────────┴─────┴──────┴──────────┴────────────┴─────────┴─────────────────┘
                                                      source-dir: '.'
                                               output-dir: '.ash/ash_output'

Scan incomplete: grype (MISSING)
```

When the terminal is narrower than 100 columns, or the output is not a terminal (as when
you redirect it to a file), the headers are shortened to S, C, H, M, L, I, Time, Action,
Result, and Thresh, and the threshold reads `MED (g)`.

| Column | Meaning |
|---|---|
| Suppressed | Findings a suppression matched. They are not in the severity columns and never count as actionable. |
| Critical to Info | Unsuppressed findings at each severity (see [How ASH counts findings](#counting)). |
| Duration | How long the scanner ran. |
| Actionable | Unsuppressed findings at or above the scanner's threshold. These decide whether the scan fails. |
| Result | The scanner's status, below. |
| Threshold | The threshold and where it came from: `global` is `global_settings.severity_threshold` (default `MEDIUM`), `config` is the scanner's own `scanners.<name>.options.severity_threshold`. |

The Result column has five values. A row takes the first one that applies, in this
order: `ERROR`; `FAILED`; `SKIPPED` because the scanner was not selected or its platform
is not supported; `MISSING`; `SKIPPED` because it had nothing to read; `PASSED`.

| Result | What happened | What to do |
|---|---|---|
| `ERROR` | The scanner produced no usable result for a target: its tool failed, or never started as asked, recorded with the start-failure code 127 (a sandbox the configuration asks for that ASH cannot provide, for example). One good target does not outweigh another, so the row is `ERROR` when any target failed or was never evaluated. On Linux and macOS, a tool ended by a signal ASH did not send, such as an out-of-memory kill, is `ERROR` whatever exit codes the scanner accepts, with an error that names the signal and an exit code of 128 plus the signal's number. How a sandbox backend's own exit code is read back is the note under the table. | Read the error in the scan output or in `ash.log`; the full record is in `scanners/<name>/source/ASH.ScanResults.json`. |
| `FAILED` | The scanner ran and reported at least one actionable finding. It says nothing about the tool crashing. | Fix or suppress the findings. |
| `SKIPPED` (not selected) | The scanner was not selected (`--scanners`, `--exclude-scanners`, `enabled: false`, or `--python-only`), or its platform is not supported. | Nothing, unless you expected it to run. |
| `MISSING` | The scanner never ran: its tool was not found, or was found only inside the scanned directory. | Install the tool (`ash dependencies install`), or see [Troubleshoot](troubleshoot.md). |
| `SKIPPED` (nothing to read) | The scanner had nothing to read, such as cdk-nag with no CloudFormation template, npm-audit with no lockfile beside a `package.json`, or actionlint with no workflows. These are `SKIPPED` whether or not their tools are installed. | Nothing, unless you expected it to find files. |
| `PASSED` | The scanner ran and nothing reached its threshold. Findings below the threshold still show in the severity columns. | Nothing. |

Under a sandbox backend that reports a signal death as its own exit (bwrap and firejail; ASH knows which backends report this way), a scanner exit of 128+N is read back as a likely death by signal N: the scanner's row is ERROR with a reason that says 'likely' and names the exit code it came from, and the run's exit reflects it. This is an inference from the shell convention. A scanner that declares its tool's exit code a count of findings (cfn_nag) opts out, and such an exit grades by the findings the tool rendered; a native signal death still reads as one for every scanner. Unsandboxed runs and backends without the behavior keep such an exit as the tool's own answer.

The read-back takes only exits 129 through 192 (N of 1 to 64); 128, 255 and codes above the range stay the tool's own answer. Its fail-closed direction is deliberate: a tool that itself exits with such a code under such a backend reads as a signal death, which errs toward never reporting a killed scan as passed. The count opt-out trades that direction away for its scanner: under such a backend a count-declaring scanner's death by signal arrives only as the backend's own 128+N exit, indistinguishable by the exit code alone from a count, so it grades by the findings the tool rendered.

Lines under the table add what the status cannot say: `Incomplete coverage` names a
scanner that could not read some of its inputs, `Scan incomplete` lists the scanners
that did not finish, and a stale content database is reported there too.

The exit code follows the table. By default an `ERROR` or `MISSING` row, a scan where
every scanner was `SKIPPED`, including one in which no selected scanner had a file to
scan, or a file a converter could not convert makes the scan exit 1, and an actionable finding makes it exit 2. [Set the gate](set-the-gate.md) changes
these rules, and [Exit codes](../reference/exit-codes.md) lists them all.

The Markdown, text, and HTML reports carry the same table, and `ash.flat.json` has the
same counts under `scanner_metrics`.

## How ASH counts findings {#counting}

The counts come from the aggregated SARIF after suppressions are applied, so the table,
the reports, and the exit code agree on which findings are actionable.

A finding counts as suppressed when its SARIF result carries a suppression: one ASH
applied from a `global_settings.suppressions` entry or an inline `ash-ignore` comment,
or one the scanner recorded itself. A finding under `global_settings.ignore_paths` is
removed, not counted. See [Suppress findings](suppress-findings.md).

ASH gives each unsuppressed finding one severity, from the first of these that exists:

1. The severity the scanner integration assigned (the result's `issue_severity`
   property: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO`).
2. The rule's CVSS base score (its `security-severity` property): 9 or more is
   critical, 7 or more high, 4 or more medium, above 0 low. A score of 0, or one that
   is not a number from 0 to 10, counts as no score.
3. The SARIF level: `error` is critical, `warning` medium, `note` low, and `none`
   info. A result that states no level takes `none` when its `kind` is not `fail`,
   else its rule's `defaultConfiguration.level`, else `warning`. A level that is not
   one of the four also counts as `warning`.

So a rule's CVSS score wins over the scanner's level, in either direction: an `error`
advisory with a score of 5.0 counts as medium.

A finding is actionable when its severity is at or above the threshold;
[Severity thresholds](set-the-gate.md#thresholds) lists the severities each threshold
includes.

The table, the exit code, `ash inspect findings`, and every report except
`ash.ghas.sarif` give a finding this same severity. Formats with a scale of their own
carry it in that scale: GitLab SAST as `Critical` to `Info`, and OCSF as `severity_id` 5
to 1.

`ash.ghas.sarif` gives each rule one `security-severity` score, which GitHub code
scanning reads as the severity of that rule's alerts. The score is the first of these
that exists:

1. The score the rule's scanner gives it, unchanged.
2. The score for the most severe of the rule's findings, suppressed findings included,
   from the table below. A finding's severity here is its `issue_severity`, else its
   SARIF level, as in the list above.
3. The score for the rule's `defaultConfiguration.level`, read the same way.
4. 6.0.

| ASH severity | `security-severity` | GitHub shows |
|--------------|---------------------|--------------|
| CRITICAL | 9.5 | Critical |
| HIGH | 8.0 | High |
| MEDIUM | 6.0 | Medium |
| LOW | 3.0 | Low |
| INFO | 1.0 | Low |

So every alert from one rule shows the same severity, and a rule that its scanner scores
can show a severity other than ASH's: a finding with `issue_severity` `HIGH` under a rule
scored 5.0 is high for ASH and medium on GitHub. GitHub reads a score of 0.0, or one
outside 0.1 to 10.0, as no security severity.

ASH does not merge findings across scanners. When two scanners report the same issue,
such as grype and trivy finding one vulnerable package, it is counted twice. See
[How ASH works](../concepts/how-ash-works.md#findings-are-merged-not-deduplicated).

## Pick the file to open

All paths are relative to the output directory.

| To | Open |
|---|---|
| Read the findings in a browser | `reports/ash.html` |
| Paste a summary into a pull request | `reports/ash.summary.md` (`--compact-report` shortens it) |
| Read a plain-text summary | `reports/ash.summary.txt` |
| Upload to GitHub code scanning or another SARIF tool | `reports/ash.ghas.sarif` or `reports/ash.sarif`; see [Export reports](export-reports.md) |
| Open the findings in a spreadsheet | `reports/ash.csv` |
| Process the results in a script | `ash_aggregated_results.json`, or `reports/ash.flat.json` for one record per finding |
| Find out why a scanner is `ERROR` or `MISSING` | the scan output, `ash.log`, and `scanners/<name>/source/ASH.ScanResults.json` |
| See a scanner's own output | `scanners/<name>/source/` |
| Check which files were selected for scanning | `ash-scan-set-files-list.txt`, and `ash-ignore-report.txt` for the ignore rules |
| Clean up stale suppressions | `reports/ash.unused-suppressions.md` |

In `ash_aggregated_results.json`, a scanner's row says why it did not run.
`missing_reason` on a `MISSING` row gives the reason: the tool that was not found and
where ASH looked, what the scanner's own check reported (semgrep offline with no rule
cache, for example), or that the tool was found only inside the scanned directory.
`skipped_reason` on a `SKIPPED` row names the option
that left the scanner out, or what it had nothing to scan, as in
`no CloudFormation template in the scanned files`. `error_reason` on an `ERROR` row gives
the cause in one short sentence that names no path, and `error_reason_code` gives its
kind as a short code, such as `timed_out`, `could_not_start`, `exit_code_rejected`,
`results_not_written`, `no_result` or `config_file_missing`. The row's `exit_code` is the tool's
exit code, the highest over its targets, the start-failure code 127 for a tool that
could not start as asked, or `null` when no tool ran.

The HTML, Markdown and text reports list the same reasons under their scanner table, as
"Scanners that did not run", with the scanners that share a reason on one line. The
compact Markdown report lists them for `MISSING` and `ERROR`
scanners only, since it leaves `SKIPPED` rows out of the table.

An `ERROR` scanner is listed there with its `error_reason`, for example
`checkov (ERROR): its tool exited with code 2, which this scanner does not accept
as a completed run, so its results file is not graded`. The full text, with the tool's
command, its exit code and where its stderr was saved, stays in the `errors` of the
scanner's entries under `additional_reports` in `ash_aggregated_results.json`, and in
`ash.log`.

ASH records the reason where the failure happens: a timeout, a tool that could not be
started or stopped, output ASH could not record or read, an exit code the scanner does
not accept, a result it could not grade, a content database that is absent or older than
the configured policy allows, targets no rule was evaluated against, and a scanner that
could not be built. When a tool's results file is the problem, the reason says which
way: the file is larger than ASH reads (`results_too_large`), is empty
(`results_empty`), holds no SARIF run (`results_no_run`), is not SARIF ASH can read
(`results_unreadable`), or the tool ended without writing it (`results_not_written`).
A directory left where the file should be gets none of these. Some scanners that read
their own file give fewer of them:

- ferret-scan, snyk-code and trivy-repo read a file of any size, so they never give
  `results_too_large`. When snyk-code's tool exits 1, which it uses for issues found, a
  file with no result is named `exit_code_contradicts_output`, not `results_no_run`.
- syft writes CycloneDX, so its `results_unreadable` says the file is not CycloneDX ASH
  can read. It gives neither `results_too_large` nor `results_no_run`. A file that holds
  only `null` is empty (`results_empty`), as it is for the scanners that read a SARIF
  file. A JSON object that names neither `bomFormat` nor `specVersion`, such as `{}`, is
  no bill of materials: it is `results_unreadable` and the row is `ERROR`, where it used
  to read as a scan that found nothing. A bill of materials that names either one and
  lists no components still passes.
- detect-secrets reads the output of its worker, which is not SARIF, so its
  `results_unreadable` says the worker's output could not be read, and it has no
  `results_no_run`. The worker writes a list, and an empty list is a scan that found
  nothing. JSON that is not a list, such as `{}` or `""`, is `results_unreadable` and the
  row is `ERROR`, where it used to read as a scan that found nothing. Output with
  nothing in it, or only `null`, is `results_empty`, as it is for the other scanners.
- gitleaks reads a second report when the scanned tree's `.gitleaksignore` names files
  that it scans again. That report is read as the first one is: a report larger than
  ASH reads is `results_too_large`, a link or a file that is not a regular file is not
  followed, and a byte-order mark, a byte that is not UTF-8 or a control character
  inside a string is read as the tool meant it. A missing report is `rescan_failed`,
  not `results_not_written`, and so is a link or a file that is not a regular file where
  the report goes; a re-scan that ran out of time is `timed_out`. A report that is empty,
  or holds only `null`, is `results_empty`. A SARIF log with no run, as `{}` or an empty
  list of `runs` is, is `results_no_run`. A report that is not JSON or is nested deeper
  than ASH reads is `results_unreadable`, and so is JSON that is not a SARIF log the
  first report would be read as: a list, a `runs` that is not a list, a run that is not
  an object or names no tool, or `results` that are not a list. Its sentence says it is
  the re-scan report that cannot be read. The row is `ERROR` for each of these, whatever
  the first report found, because the findings that the ignore file hides would
  otherwise go unreported.
- cdk-nag and cfn-lint read one report for each template or batch of templates, and
  neither gives `results_too_large`. A report that was never written, is empty, cannot be
  read, or holds no run gives the matching code, and the row's sentence counts the
  templates no rule was evaluated against (see below). A cfn-lint file that holds no
  SARIF run used to read as a scan that found nothing, and is now `ERROR` with
  `results_no_run`. cdk-nag's report is not SARIF, so for it `results_unreadable` means
  the validation report could not be read, and `results_no_run` means it lists no
  plugin. A pack that failed gives no code, and neither do the other failures that come
  before any report is written, except a cdk-nag wrapper that could not be imported,
  which gives `module_import_failed`. A link that points nowhere, or a directory, where
  the report should be gives none either; the row says `not_evaluated`.
- semgrep and opengrep also write a list of the files they scanned, which is not the
  results file. When that list is missing, empty, not JSON, nested deeper than ASH
  reads, larger than 64 MiB, not a regular file, without a `paths` object, or cannot be
  read, and the SARIF holds no result, the row is `ERROR` with `nothing_scanned`: an
  empty report beside a list that cannot be read does not show that anything was
  scanned. A report that holds a result keeps its findings and its status, and ASH logs
  one warning.
- actionlint, cfn-guard, cfn-nag, guarddog and npm-audit read their tool's standard
  output, so these reasons do not describe them. A cfn-nag report that holds no SARIF
  run is a template no rule was evaluated against (`not_evaluated`), and a guarddog
  document with no results object, or with a `risks` that is neither a list nor null,
  is a failed target (`targets_failed`); neither reads as a scan that found nothing.
- hadolint reads standard output too, one chunk of Dockerfiles at a time. When no chunk
  can be used it gives `results_empty` if the output is only white space, a
  byte-order mark or `null`, `results_no_run` if it holds no run, and
  `results_unreadable` for anything else it cannot read as SARIF: text that is not
  JSON, a document cut off, a list, or a document nested deeper than ASH reads. When
  only some chunks cannot be read, their Dockerfiles are targets no rule was evaluated
  against, under the code that chunk's report would have given alone, and the findings
  of the other chunks are kept.

For cdk-nag and cfn-lint, which read one report for each template or batch of templates,
one report can be the problem while the others are fine. The row then carries the first
code such a report gave, under a sentence that counts the templates no rule was
evaluated against, as in `no rule was evaluated against 1 of its target(s)`, and the
row's `errors` name each of them. The sentence is the count because the code speaks for
one report and the scan may have graded the rest. A row that is `FAILED` on a finding
keeps no reason. A timeout in the same pass takes the row's reason over from these: it is
`timed_out`, or `could_not_stop` when ASH could not stop the tool, and the lines about
the unevaluated templates and any left-out results stay in the row's `errors`. A row
that is `ERROR` for another cause, such as a stale content database, keeps that cause's
reason.

Some scanners also name the failures of their own checks, such as a
config file that does not exist or that ASH will not run the tool with, an ignore file
in the scanned tree, an exclusion the tool cannot express, a directory the tool cannot
safely work in, files the tool would upload that the configuration leaves out, output
that is not the shape the tool writes, or a scan that read none of the files it was
given. A sentence built
from a value says the count or the option name and never the path. When the counts
decide the status and no recorded error has a sentence to show, the sentence says so, as
in `it failed on 2 of its 3 target(s)`. A scan that crashed is not one of those: the
counts it kept before it stopped say nothing of why, so with no sentence to show its
reason is `its run failed`.

An `ERROR` row has a `null` `error_reason` when nothing recorded a reason, as in a
results file written before ASH recorded them, or when a scanner's error gave none. The
reports then build one, from the first of these that applies. The first sentence of the
scanner's recorded failure comes first, and it is listed over one made from the scanner's
counts: how many targets failed does not say what failed them. When the scanner has no
recorded failure to quote, the reports use what its record shows: `its run failed` for a
crash, `its recorded target counts cannot be read`, `no result was recorded for it`, or
the counts sentence above. `ash report` lists the result in the text, Markdown and HTML
reports and in `scanner_metrics` of the flat JSON report, and leaves the results file it
read as it was. A scan and `ash merge` write the reason made from the record onto the
row, so the file they write holds it. A row whose reports list the scanner's own
recorded sentence keeps `null`. A scanner whose record shows a status, no crash, usable
counts and no failed target, and whose recorded failure gives no sentence, is not
listed. A reason or sentence that would show a path, or is longer than 200 characters,
is not listed. A scanner in `ERROR` only because its content database is stale is
reported under its own heading.

To read the results from a script:

```python
import json
from pathlib import Path

results = json.loads(
    Path(".ash/ash_output/ash_aggregated_results.json").read_text(encoding="utf-8")
)
for name, row in sorted(results["scanner_results"].items()):
    if row["status"] != "SKIPPED":
        print(name, row["status"], row["actionable_finding_count"])
```

<!-- doctest: output -->
```text
detect-secrets FAILED 1
```

### Scanner output ASH could not read {#output-left-out}

A scanner's tool sometimes writes a report with a part its format does not allow: a
region with a line below 1, a key the format does not define, a number where it wants
text. ASH reads that report on a copy and handles each such part one of two ways,
depending on whether the finding survives it.

A repair keeps the finding. When removing or rewriting the part changes nothing the
finding says (its severity, its kind, whether a suppression covers it, its rule, its
locations, its message), ASH drops the part or writes the number as text, and the
finding stays in the results. A repair changes no scanner's status, and the human reports
do not list it. It shows in three places:

- The results JSON. A scanner whose report needed a repair has an `output_left_out`
  record in its entries under `additional_reports` in `ash_aggregated_results.json`,
  with the number of results read, the number of parts repaired, and each kind of repair
  with its count.
- The SARIF ASH writes. The repair is a warning notification on the scanner's run, and a
  warning fails no scan. A bill of materials has no run, so syft's repairs are in the
  other two places only.
- `ash.log`. One warning each time a scanner runs on a target, so one per scanner and
  target. zizmor can audit a target in several batches and logs one warning per batch,
  each counting only that batch. The record in the results JSON is the target's total
  over its batches.

Each repair is named by kind and by where it was, as field names and list positions. The
record never holds a value from the report, a path, a host or a user name.

A left-out result does not keep the finding. When a result is unreadable in a way ASH
cannot repair without guessing, such as a missing message or a severity level the format
does not allow, ASH leaves that one result out and keeps the rest of the report. For
syft's bill of materials the part left out is a component, and the line says so. A
report that is damaged outside its results, such as a run that names no tool, is still
refused whole: the scanner is `ERROR`. When the scan itself fails on such a report, the
row carries no `output_left_out` record, since nothing of the report was kept.
cfn-guard, cfn-lint, cfn-nag and hadolint read a report for each template or chunk of
templates, and refuse only that one report: its templates are recorded as not
evaluated, and the record of the other reports they read stays. A report that ASH's own
grading refuses after the scan returned keeps its record as well. The
`output_left_out` record counts a result left
out under `left_out`; a scanner that audits one target in several batches or lockfiles
has one record for the target. The text, Markdown and HTML reports list one line for
each such scanner, under "Scanner output ASH could not read", whatever its status is and
whether or not the report includes its summary. The line is one total for the scanner,
over its targets that left results out. In the text report:

```text
Scanner output ASH could not read:
- scanner-name: ASH left out 1 of the 12 results its tool reported, which it could not read (a required field missing).
```

A result that is left out may have been the only finding, or the only one at or above the
threshold, so the rest of the report cannot show the scan was clean. ASH grades the row
the way it grades a target no rule was evaluated against. A `PASSED` or `SKIPPED` row
becomes `ERROR`, with `error_reason_code` set to `output_left_out`. Its `error_reason` is
the sentence of the first target that left results out, the source target's before the
converted target's, so it is the line's sentence when only one target did. When both
did, the line gives the total over both and the `error_reason` gives that one target's
own counts. A `FAILED` row stays `FAILED`: its findings are real, and the line says what
else was lost. A scanner whose report only needed repairs keeps the status its findings
give.

A claim that results were left out which ASH cannot record is graded the same way. That
is a count that is not a non-negative whole number. A `PASSED` or `SKIPPED` row becomes
`ERROR` with `output_left_out`, its `error_reason` is the general form of that sentence,
"ASH left out some results its tool reported, which it could not read", and it keeps no
`output_left_out` record, so the scanner is not listed under "Scanner output ASH could
not read". A `FAILED` row stays `FAILED`.

The reason code for this is `output_left_out`: ASH left out some results its tool
reported, which it could not read. An `ERROR` row with this code is also listed under
"Scanners that did not run", with its `error_reason`. When the scanner's tool also timed
out in the same pass, the row's reason is the timeout's (`timed_out`, or
`could_not_stop`), and the line about the left-out results stays in the row's `errors`.
A row that is `ERROR` for another cause keeps that cause's reason.

An `ERROR` row makes the scan exit 1 by default: `fail_on_incomplete_scanners` is on, and
a scanner that is `ERROR` or `MISSING` makes the scan incomplete (see
[Set the gate](set-the-gate.md#incomplete)). So a result left out of a report that would
otherwise have passed fails the scan. A result left out of a `FAILED` row does not change
the exit code its findings give.

## The `ash results` command group {#results-group}

The commands that work on results a scan already wrote, and run no scan themselves, live
under one noun: `ash results report`, `ash results diff`, `ash results trend`,
`ash results merge` and `ash results inspect`. Each takes the same options and behaves the
same as the top-level command it replaces.

The old top-level spellings (`ash report`, `ash diff`, `ash trend`, `ash merge` and
`ash inspect`) still work in 3.9. Each prints one `DeprecationWarning` line on standard
error that names its replacement, and all five are removed in 4.0. They no longer appear in
`ash --help`. Standard output, exit codes and options are unchanged, so a script that reads
them keeps working while you move it to the new spelling. The sections below use the
top-level spelling; add `results` after `ash` to use the new one.

## Print a report in the terminal with `ash report`

`ash report` renders a report of the last scan and prints it to standard output. It reads
`ash_aggregated_results.json` only from `.ash/ash_output` under the current directory, and
does not write a report file:

```bash
ash report
```

The default format is `markdown`. `--format` takes any reporter name, including reporters
a scan does not run by default, such as `yaml`:

```bash
ash report --format text
```

To read another output directory, pass `--output-dir`, or set `ASH_OUTPUT_DIR`. ASH looks
for the results file in `.ash/ash_output` and `ash_output` under that directory, and in the
directory itself, and reports on the one it finds:

```bash
ash report --output-dir build/ash-results --format sarif > build/ash-report.sarif
```

When more than one of the three holds a results file, ASH prints
`More than one scan results file found:` with each path, reports on none, and exits 5.
Point `--output-dir` at the directory that holds the one to report on.

`ash report` writes its log to standard error, so standard output holds the report
alone. The text, Markdown and HTML reporters neutralize a finding's scanner text as
they build the document: a control character is written as a visible escape, and a CI
command form is broken where it stands, so no line of the document is one a CI runner
reads as a command. A JSON report, such as SARIF, carries scanner text as data, command
forms included. To get the report exactly as the reporter wrote it, redirect standard
output to a file, as in the command above: ASH then writes the reporter's output
unchanged, so the command above writes a SARIF file.

On a pipe, ASH changes every line of the report that a CI system (GitHub Actions, Azure
Pipelines, or TeamCity) would read as a command, so that none of them runs, whether or
not a CI variable is set. A JSON report has the `#` of a `##name[` form written as JSON's
own escape for it, so it parses to the same document. On a terminal it changes those
lines when `GITHUB_ACTIONS`, `TF_BUILD`, or `TEAMCITY_VERSION` is set. Apart from that,
the output on a pipe is the reporter's output as the reporter wrote it, not wrapped or
styled. On a terminal with color, JSON is indented and Markdown is rendered. On a
terminal, with or without color, no character a terminal acts on is written as it is: a
text or Markdown report already holds it as the escape the reporter wrote, such as
`\x1b` for an escape character in a file name, and a JSON report shows it as JSON's own
escape, such as `\u001b`. A Markdown report that holds such escape text is written as
that text, not rendered. ASH's own messages, such as a refusal that quotes a path, have
their CI command lines changed the same way even when they go to a file; only the
report itself is written to a file as is.

A missing results file prints `No scan results found:` with the paths it checked, and
exits 1. With `--output-dir` or `ASH_OUTPUT_DIR` the message names the three paths ASH
looked in (`none of … exists`); otherwise it names
`.ash/ash_output/ash_aggregated_results.json` under the current directory, in full
(`… does not exist`). `ash report` creates nothing then, and an output directory under a
directory it cannot search counts as missing. An output directory that exists but cannot
be entered is refused with exit 5, `Output directory cannot be entered:` and the path as
given. So is an output directory that is a file, `Output directory is not a directory:`,
and a path the system cannot look up, such as one holding a NUL character,
`Output directory is not a valid path:`. None of these refusals creates anything. An
unknown format is refused before the results are read: ASH
prints `Error: Reporter plugin '<name>' not found.` and the reporter names, and exits 5.

<!-- doctest: run expect-exit=5 -->
```bash
ash report --format nosuch
```

The reporters are listed in [Reporters](../reference/reporters.md).

## Explore findings with `ash inspect findings`

`ash inspect findings` opens an interactive browser of the findings in the terminal. It
reads `ash_aggregated_results.json` from `.ash/ash_output`, or from `--output-dir`:

<!-- doctest: illustrative reason="opens an interactive terminal application" -->
```bash
ash inspect findings --output-dir build/ash-results
```

| Press | To |
|---|---|
| `j`, `k` | Move to the next or previous finding |
| `v` | Show the selected finding, with its code snippet when the scanner gave one |
| `s` or `/` | Search; `Escape` leaves the search |
| `f` | Show or hide the filters |
| `h` | Show or hide suppressed findings (hidden at start) |
| `x` | Suppress the selected finding |
| `q` | Quit |

The Severity column uses the same severity as the summary table (see
[How ASH counts findings](#counting)).

`x` asks for a reason and an optional expiration date, then adds a suppression for that
rule, file, and line to a config file: the one `--config` or `ASH_CONFIG` names, else the
config file a scan of the current directory would use, else `.ash.yaml` in the current
directory. It writes YAML, or JSON to a `.json` file. It refuses a TOML file, and a file
that `extends` another and has no suppressions list of its own, because writing one there
would replace the base file's list. If the file already has the same suppression, `x`
writes nothing; one that differs, such as another line range for the same rule and file,
is added. The suppression applies from the next scan. See
[Suppress findings](suppress-findings.md) before you suppress from here.

## Check which SARIF fields survive with `ash inspect sarif-fields`

`ash inspect sarif-fields` is for plugin authors and for debugging a scanner integration.
It reads every scanner's own SARIF under `scanners/` and the reports' SARIF under
`reports/`, and shows which fields each scanner fills in and whether they reach the
aggregated report:

```bash
ash inspect sarif-fields --sarif-dir .ash/ash_output --output-dir build/sarif-fields
```

It prints a summary and writes `sarif_fields.json`, `sarif_fields.csv`,
`sarif_excluded_fields.json`, `sarif_excluded_fields.csv`, and
`sarif_validation_report.html` to the output directory, which defaults to
`.ash/ash_output/inspect` under the current directory. It exits 1 when it finds no SARIF
files.

`ash scan --inspect` runs the same analysis at the end of a scan, on that scan's output
directory, and writes the files to its `analysis/` directory.
