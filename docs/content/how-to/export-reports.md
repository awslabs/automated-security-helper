# Export reports

Every scan writes its reports to `reports/` in the output directory
(`.ash/ash_output/reports/` by default). Thirteen reporters are on by default, and each
writes its own file (`unused-suppressions` writes two), so the usual way to export is to
pick the file your destination reads:

| Destination | File in `reports/` |
|---|---|
| GitHub code scanning | `ash.ghas.sarif` |
| Other SARIF consumers (IDEs, code review tools) | `ash.sarif` |
| GitLab security reports | `ash.gl-sast-report.json`, `ash.gl-dependency-scanning-report.cdx.json` |
| CI test results | `ash.junit.xml` |
| SBOM tools | `ash.cdx.json` (CycloneDX), `ash.spdx.json` (SPDX, off by default) |
| Security data lakes, SIEMs | `ash.ocsf.json` |
| Spreadsheets | `ash.csv` |
| A person | `ash.html`, `ash.summary.md`, `ash.summary.txt` |
| Your own scripts | `ash.flat.json` |

[Reporters reference](../reference/reporters.md) lists every reporter with its options, and
[Output files](../reference/output-files.md) describes the rest of the output directory.

## Choose which reports to write {#formats}

To write fewer files, pass `--output-formats` (or `-f`) with a comma-separated list:

<!-- doctest: run expect-exit=2 -->
```bash
ash scan --scanners detect-secrets --output-formats sarif,junitxml
```

When detect-secrets finds a secret, the scan exits 2, and `reports/` holds only the two
files you asked for:

```bash
ls .ash/ash_output/reports
```

<!-- doctest: output -->
```text
ash.junit.xml
ash.sarif
```

The option works like this:

- It accepts the name of every reporter ASH ships, including `github-ghas`,
  `gitlab-sast`, `gitlab-cyclonedx`, and `unused-suppressions`, and the names of the AWS
  reporters, which write a report only when an operator loads their plugin module. It also
  accepts `aggregated`, `dict`, and `custom`, which no reporter writes. Reporters
  left out of the list do not run. A reporter from your own plugin module cannot be
  named; it runs only when no list is given.
- An unknown name stops the scan with a usage error before scanning, and exits 5.
- The list narrows the enabled reporters and does not turn on a disabled one. `yaml`
  and `spdx` are disabled by default. Naming one writes nothing until you enable its
  reporter; ASH logs an error in `ash.log` that names the setting. The `asff` reporter
  is also off by default. To export ASFF from a saved scan, see [Export ASFF without
  AWS credentials](../plugins/aws.md#asff).

To make the same choice for every scan, list the names under `output_formats` in your
ASH config file. It also takes one name, or names separated by commas, as
`--output-formats` does, and a name it does not accept makes the configuration invalid
(exit 3). `--output-formats` replaces the configured list for one scan, and with neither,
every enabled reporter writes its report. In a workspace scan, a project's
`output_formats` applies to that project's reports, and the combined reports follow
`--output-formats` only:

<!-- doctest: run expect-exit=2 -->
```bash
cat > .ash.yaml <<'EOF'
output_formats:
  - sarif
EOF
ash scan --scanners detect-secrets
```

```bash
ls .ash/ash_output/reports
```

<!-- doctest: output -->
```text
ash.sarif
```

To control reporters from configuration, turn each one on or off. This adds SPDX to the
default set and drops HTML:

<!-- doctest: config kind=ash -->
```yaml
reporters:
  spdx:
    enabled: true
  html:
    enabled: false
```

On the command line, the same settings are
`--config-overrides reporters.spdx.enabled=true --config-overrides reporters.html.enabled=false`.

To produce one more format after a scan, render it from the saved results with
`ash report`. It runs any loaded reporter, including reporters that are disabled, apart from
the AWS reporters, which run only when `--config-overrides` turns them on
([Rendering a reporter from saved results](../plugins/aws.md#ash-report)), and it prints the
report alone to standard output:

```bash
ash report --format gitlab-sast > gl-sast-report.json
```

## Compare two saved scans {#compare-scans}

Use [`ash diff`](../reference/cli.md#diff) with the earlier results first. It reads both
files without running a scan or changing any reports.

<!-- doctest: illustrative reason="requires two saved ASH scan results files" -->
```bash
ash diff baseline/ash_aggregated_results.json current/ash_aggregated_results.json
ash diff baseline/ash_aggregated_results.json current/ash_aggregated_results.json --format json
```

The JSON groups are `new`, `absent_after`, `moved`, `severity_changed`,
`suppression_changed`, and `warnings`. `moved` holds the findings ASH paired across the
two reports although their IDs differ because the finding changed line, as `before` and
`after` entries. `absent_after` means
the second report did not record the finding, not that it was fixed; the MCP tool
`diff_scan_results` returns the same findings under the name `resolved`. Compare full scans of the same project with the same scanner and
rule configuration. For a workspace, compare results from the same individual
project; do not mix them with a standalone scan. For a sharded scan, run `ash merge`
first. Results narrowed by `--changed-files-only` are refused. Incomplete scanner
coverage, different recorded ignore-file exclusions, or inputs marked unscanned
produce warnings.

ASH matches by finding ID and refuses reports with duplicate IDs. A finding that
moves to a different line, with no stable fingerprint from the scanner, is listed under
`moved` when ASH can pair it unambiguously, and as both new and absent when it cannot.
The command
exits 0 after a successful comparison even if findings changed, and 1 when it cannot
read or compare the results. It is not a CI findings gate. To follow findings over more
than two scans, see [Track findings over time](track-findings-over-time.md).

## GitHub code scanning {#github}

Upload `ash.ghas.sarif`. It is SARIF 2.1.0 in which every rule a scanner declares gets a
`security-severity`, the scanner's own or one from its most severe finding (see
[How ASH counts findings](read-results.md#counting)), so GitHub shows those findings as
Critical, High, Medium, or Low. A
scanner that declares no rules, such as detect-secrets, gives results with no rule entry,
and GitHub shows those by their SARIF level. The file leaves out suppressed findings
(`exclude_suppressed`, default `true`), because GitHub has its own dismissal workflow. The
job needs `security-events: write`, and the upload step has to run when the scan step
fails, because a scan with findings exits 2:

<!-- doctest: config kind=github-actions runner=none reason="one step of the workflow on how-to/ci/github-actions.md, which runs it" -->
```yaml
- name: Upload SARIF to code scanning
  if: ${{ !cancelled() }}
  uses: github/codeql-action/upload-sarif@9b3254085494b55a0f7c4c2b3d2d52cc712ce370 # v4.39.1
  with:
    sarif_file: .ash/ash_output/reports/ash.ghas.sarif
    category: ash
```

[Run ASH in GitHub Actions](ci/github-actions.md) has the complete workflow, including
the reusable workflows ASH ships.

Do not upload the SARIF of a scan run with `--baseline`: it holds only the findings the
baseline lacks, and GitHub replaces earlier results for the same tool and category with
whatever an upload carries. The reusable workflows skip that upload and print a notice
([Gate on new findings](ci/github-actions.md#baseline)).

## GitLab {#gitlab}

GitLab reads three of the files, each under its own `artifacts:reports` keyword:

| File in `reports/` | Keyword |
|---|---|
| `ash.gl-sast-report.json` (GitLab SAST report, schema 15.2.2) | `sast` |
| `ash.gl-dependency-scanning-report.cdx.json` (CycloneDX) | `cyclonedx` |
| `ash.junit.xml` | `junit` |

GitLab uploads report artifacts whatever the job's result, but it ingests the findings of a
security report such as `sast` only when the job that produced it succeeds. A scan with
findings exits 2, so the job that runs ASH has to succeed and leave the verdict to a later
job. [Run ASH in GitLab CI](ci/gitlab-ci.md) has the two jobs that do this.

The SAST report keeps suppressed findings at severity Info with the reason in their
`solution` field. Set `reporters.gitlab-sast.options.exclude_suppressed: true` to leave
them out.

## JUnit {#junit}

`ash.junit.xml` has one test suite per scanner and one test case per finding. Suppressed
findings and findings below the severity threshold are written as skipped test cases,
and actionable findings as `<error>` elements, with three exceptions where a CI test
view and the scan disagree. A result of kind `pass` or `informational` at level `note`,
or at level `none` or `null` with an `issue_severity` above INFO, is a passing test case
where another finding would be an `<error>`, though the scan fails on it at or above the
threshold. A `notApplicable` result is a skipped test case whatever its level, while
the scan counts one whose level or `issue_severity` reports a problem. To report
findings below the threshold as errors too, set
`reporters.junitxml.options.respect_severity_threshold: false`.

## CycloneDX and SPDX {#sbom}

`ash.cdx.json` is the software bill of materials that syft produces. When no SBOM
scanner ran, for example because syft is not installed or `--scanners` left it out, the
file is still a valid CycloneDX document. Its `components` list is empty, and a
`compositions` entry with `aggregate` set to `unknown` tells a consumer that the
inventory's completeness is not known, rather than that the project has no
dependencies:

<!-- doctest: config kind=other reason="a CycloneDX document, not ASH configuration" -->
```json
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[],"compositions":[{"aggregate":"unknown"}]}
```

`ash.gl-dependency-scanning-report.cdx.json` then has an empty component list in
GitLab's format. `ash.spdx.json` converts the same SBOM to SPDX 2.3 and is written only
when you enable the `spdx` reporter.

## CSV, HTML, and the summaries {#other}

- `ash.csv` has one row per finding, with suppression status and justification columns.
  A `result_kind` column holds the SARIF kind of each row's result. A row whose result is
  of kind `pass`, `notApplicable` or `informational` states no finding only when that
  result's level is `none` or not stated and no `issue_severity` it declares is above
  `INFO`; the reports count such a row in no total. A row of one of those kinds whose
  result states the level `note`, `warning` or `error` is a finding, even when its
  `severity` is `INFO`. The CSV has no column for the level or for whether a row states a
  finding, so `result_kind` and `severity` alone cannot tell such a finding from a row
  that states none; the `raw_data` column holds the result as SARIF JSON, and the `level`
  in it can, unless the cell's text holds a CI command form, such as `##vso[`. The CSV
  breaks each such form in every cell, so such a `raw_data` cell is not valid JSON;
  `ash.flat.json` writes `raw_data` without the break.
- `ash.html` is a single page with inline styles, suitable for an artifact viewer.
- `ash.summary.md` is a Markdown summary for pull request comments. `--compact-report`
  shortens it.
- `ash.summary.txt` is plain text for logs.

## Correlate one observation across scanners {#correlation}

Two scanners that find the same secret, or the same advisory against the same package,
report two findings with two ids: finding ids deliberately include the scanner and the
rule, and ASH never deduplicates. For grouping those findings, carrying reports also
export a cross-scanner **correlation id**, the same value on every finding of a run that
reports one observation:

- `secret/<sha256>` on secret detections, keyed by file, start line, and workspace
  project (plus the converted-tree marker for a converted file) — no scanner, no rule.
  A secret detection is a finding of a secrets scanner, or one whose rule id or own rule
  marks a credential: a `secret.` or `secrets.` segment or the `CKV_SECRET_` prefix in
  the rule id, or a `secret`, `secrets`, CWE-798, or CWE-321 tag on the result or its
  own rule (trivy tags its secret rules `secret`). A dependency scanner's finding (SCA
  or SBOM, such as npm-audit) is not one by a CWE tag, which names a weakness of the
  dependency. Two secrets on one line share the id; the per-scanner finding id still
  tells them apart.
- `dep/<sha256>` on dependency findings, keyed by the advisory id (upper-cased), the
  package name, and the installed version — no file or line, because SCA scanners put
  every package of a lockfile at its line 1.
- Other SAST and IaC findings carry none, by design. A location does not say *which*
  problem two SAST tools flagged, and IaC engines spell one resource differently
  (template logical ids vs. construct paths), so an id there would promise a correlation
  it cannot deliver.

Where it appears, always under the same absence rule (a finding with no id carries
nothing, never an empty value): the ASFF reports' `ProductFields["ash/correlationId"]`,
the SARIF report's `result.properties["ash/correlationId"]` (kept by the GitHub GHAS
report too), the OCSF report's `metadata.correlation_uid` and
`unmapped["ash/correlationId"]`, the GitLab SAST report's `details.ash_correlation_id`,
the `correlation_id` column of the CSV, and the `correlation_id` key of carrying
flat-JSON findings.

The id groups findings and identifies none: baselines, suppressions, diffs, and trend
matching stay keyed by the per-scanner finding id.

## Before you share a report {#share}

- Reports can contain source text. ASH masks secrets in finding messages, but a scanner
  that includes the matching source lines in its result passes them through to the SARIF,
  CSV, flat JSON, GitLab SAST, and YAML reports. Treat report files as you treat the code.
- Findings in files that ASH extracted from archives or converted from notebooks carry
  absolute paths from the machine that ran the scan.
- A reporter that fails does not change the exit code. ASH logs the error and the file is
  missing, so check that the file you upload exists.
- The AWS reporters send data off the machine. They are operator-only and off unless
  loaded; see [AWS reporters](../plugins/aws.md).
