# KICS (community plugin)

[KICS](https://github.com/Checkmarx/kics) (Keeping Infrastructure as Code Secure) finds security misconfigurations in infrastructure-as-code by running Rego queries over it. ASH runs it as `kics scan` over the scan target and reads its SARIF and JSON reports. KICS covers platforms the other IaC scanners ASH ships read less of, including OpenAPI, Pulumi and Azure Resource Manager. You install KICS: ASH does not provision it yet. ASH was written against KICS v2.1.20.

## Enabling it

KICS is a community plugin that ships with ASH. Its plugin module is loaded only when you list it, so an `ash scan` that does not list it is unchanged: no row in the results, the summary, the reports or the SARIF.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_kics_plugins
```

<!-- doctest: illustrative reason="runs a full scan, which needs every scanner installed" -->
```bash
# For one run
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_kics_plugins
```

Only the operator can load this module. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy ([What a delivered config cannot set](../../../how-to/mcp-server.md#what-a-delivered-config-cannot-set)). The exception is a module that the operator's own list names, or whose package it names: ASH keeps the file's entry for it. KICS makes three requests of its own, which ASH turns off ([What KICS sends](#what-kics-sends)), and the refusal stays as a second layer. Name the module with `--ash-plugin-modules`, `ASH_PLUGIN_MODULES`, `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_kics_plugins"]'`, or a config file outside every git checkout and the scanned directory, passed with `--config`.

With the module listed, `kics` runs by default, like every other scanner. `scanners.kics.enabled: false` turns it off again, and `--scanners` and `--exclude-scanners` select it as they select any scanner. `--scanners kics` without the module listed is refused, with a message naming the module to add. If the tool is not installed, the scanner is reported `MISSING` and the scan exits 1 (the incomplete-scan gate).

KICS runs beside the builtin IaC scanners, not instead of them, so a misconfiguration more than one of them finds is reported once by each. The plugin has no license or service gate: KICS is Apache-2.0 and runs locally.

## Installing KICS

KICS publishes its binary and its queries separately: the release archive holds the `kics` executable only, and the queries and libraries it evaluates are a second download from the same release. ASH needs both.

- **Container mode:** the ASH image does not include KICS yet; bring a `kics` with its queries beside it.
- **Local mode:** once the pinned download rows are added to ASH, `ash dependencies install --tool kics`, with the module listed in `ash_plugin_modules` (or added with `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_kics_plugins"]'`), downloads the pinned release archive and the pinned queries, verifies each against the SHA256 digest pinned in ASH, and installs them. The queries go in an `assets` directory beside the `kics` executable (or in `../share/kics/assets`), which is where ASH looks. The rows will cover Linux, macOS and Windows on x86_64 and arm64.
- **Nix mode:** the flake does not supply KICS. Bring a `kics` with its queries beside it.
- Any `kics` already on `PATH` is also used, provided its `assets/queries` and `assets/libraries` directories are in one of those two places. A `kics` binary with no queries beside it fails the scan with a message naming the directories ASH looked in.

v2.1.20 is the newest KICS release that publishes binary archives; releases v2.1.21 to v2.2.1 publish none, so v2.1.20 is the release ASH was written against and the one a pin would name until KICS publishes binaries again.

## What is scanned

**Links leaving the tree**: KICS can read any link that leaves the scanned directory. It opens a path that a JSON or YAML value in the tree names, joined to the directory of the file that holds the value, through a link of any name, to a file or to a directory: a value `creds/config.json` reads through a link `creds`. On its own walk it opens a link to a file when the name ends in a file type it scans (`.json`, `.yaml`, `.yml`, `.tf`, `.tfvars`, `.bicep`, `.dockerfile`, `.ubi8`, `.debian`, `.proto`, `.sh`, `.cfg`, `.conf` or `.ini`) or has no extension, to tell whether it holds a Dockerfile. And it follows every link below a Helm chart, which is a directory holding `Chart.yaml`, so a link leaving the tree in a directory that a link below a chart leads to is read as well. KICS has no option that leaves one link out: `kics scan --exclude-paths` matches the file a path leads to, not the link. So ASH does not give KICS the scanned directory. It gives it a copy that holds no link, and KICS never sees one. A link that leaves the directory is left out of the copy whatever it is named, whether it leads to a file or to a directory, at any depth, whatever a `.gitignore` says and under ASH's output directory too. It is listed as not scanned, with its path and the reason, and named in one warning per run. The interpreter link of a virtual environment, a Nix `result` link and a Bazel `bazel-*` link are described plainly there: they are not what KICS scans, and nothing needs to change. Leaving a link out does not change kics's status. This is read from the source of KICS v2.1.20, not measured with a run.

**The copy**: ASH copies the regular files of the scanned directory, at their own paths, into a new directory under the system temporary directory and runs KICS from inside it. That costs a copy of those files on each run, one for the source directory and one for the converted directory. The copy is removed when the run ends, however it ends, and a later run removes the copy a killed run left. ASH's own output directory inside the tree is not copied. A link that stays inside the directory is not copied either: the file or directory it leads to is copied at its own path, so KICS scans it there and not under the link's name. Such a link is listed as not scanned with that reason, and the warning counts them. A file with a second hard link, a file that is not a regular file and a file ASH cannot read are left out and listed the same way. If the temporary directory is inside the scanned directory or the output directory, kics is `ERROR` and the error says to set `TMPDIR` to a directory outside both. A copy that cannot be written, a full disk for one, is `ERROR` too: ASH does not run KICS on part of the tree.

**A file that names a path**: a JSON or YAML file can name a path outside the directory with no link, by a value with enough `..` components. Before ASH copies a file whose name ends in `.json`, `.yaml` or `.yml`, it reads the file. It leaves the file out of the copy, and lists it as one that names a path outside the scanned directory, when a string value in it, joined to the directory of the file and normalized, is a path outside the scanned directory that exists. The list names the file, not the value. A value written as an absolute path is joined under the file's directory, as KICS joins it, so it stays inside the directory and is no reason to leave a file out. A file ASH cannot parse is copied as it is, and a file over 16 MiB is not read: it is left out and listed as one ASH did not check. This is ASH's reading of those files, not KICS's, so a file KICS parses and ASH does not is not covered.

KICS is run on that copy of the whole target and picks the files it understands. Findings are reported at the file and line, at the path in the scanned directory: KICS is run from inside the copy, so the paths in its reports are relative to the directory's root, and no temporary-directory path appears in a report or a finding.

ASH's own output directory sits inside the source tree by default; it is not copied, so KICS does not read it.

A tree with nothing KICS reads (no Terraform, no CloudFormation, and so on) reports no findings. KICS reports it scanned 0 files in its own report, which ASH does not turn into a skipped result.

## Configuration

```yaml
scanners:
  kics:
    enabled: true
    options:
      # Seconds for the whole KICS scan (default 1800; null for no limit).
      scan_timeout: 1800
      # Scanner-level severity threshold override: ALL, LOW, MEDIUM, HIGH,
      # CRITICAL, or null for the global threshold.
      severity_threshold: null
```

KICS has no plugin options beyond these. ASH fixes what KICS reads so the scanned repository does not choose it:

- A `kics.config` in the scanned directory is not read. KICS loads one on its own unless it is given a config, so ASH always passes an empty one it writes outside the tree.
- A `.gitignore` in the tree does not exclude paths from the scan (`kics scan --exclude-gitignore`). KICS skips what the file names by default.
- KICS' own secret detection is off (`kics scan --disable-secrets`); use the secret scanners.
- The queries are the ones installed with KICS, never a directory from the tree.

## What KICS sends

Left as it ships, `kics scan` makes three requests of its own, and ASH turns each one off:

- **Error reports.** KICS sends a report to a Sentry endpoint set when the release is built for each error it handles, such as a file it cannot parse or a query that fails or times out. A report carries the value of every flag, the file and query names, the error text and the host name. KICS reads the environment variable `DISABLE_CRASH_REPORT` as "crash reporting enabled", so ASH sets it to `false`, which turns the reporter off. ASH also removes `SENTRY_DSN` from the environment it gives KICS, because KICS' Sentry client falls back to that variable.
- **The full-descriptions request.** After every scan, even one with no findings, KICS asks its descriptions service for the full text of the queries that fired and sends it their ids and the KICS version. ASH passes `kics scan --disable-full-descriptions`.
- **The version check.** At the start of every scan KICS sends the same service its version. KICS has no switch for this one, so ASH sets `KICS_DESCRIPTIONS_ENDPOINT` to `http://127.0.0.1:9`, the loopback address on port 9, which is closed on an ordinary host. The request is refused on the machine and goes no further.

ASH removes every `KICS_*` variable it inherits before it sets that one. KICS reads its options from such variables, and a `KICS_QUERIES_PATH` or `KICS_LIBRARIES_PATH` holding a remote address makes it download from there.

These switches follow KICS v2.1.20's source. ASH has not captured the binary's traffic, so two denials stay in place as a second layer. An MCP client cannot configure KICS at all: its whole section, `/scanners/kics/**`, is denied to every client, as for each scanner that can send data off the host. A config file in the scanned repository, and one an MCP client delivers, cannot add the KICS module to `ash_plugin_modules`: the module is loaded only when the operator's own configuration or `--ash-plugin-modules` names it.

## Severity

KICS rates every query CRITICAL, HIGH, MEDIUM, LOW, INFO or TRACE. Its SARIF report carries only a level on each rule, with CRITICAL and HIGH both `error` and INFO `none`, so ASH reads the exact severity from the JSON report KICS writes in the same run and rates each result by its query:

| KICS severity | ASH severity | SARIF level | SARIF kind |
|---|---|---|---|
| CRITICAL | CRITICAL | `error` | `fail` |
| HIGH | HIGH | `error` | `fail` |
| MEDIUM | MEDIUM | `warning` | `fail` |
| LOW | LOW | `note` | `fail` |
| INFO | INFO | `none` | `informational` |
| TRACE | INFO | `none` | `informational` |

HIGH is HIGH and not CRITICAL: these are misconfigurations, and KICS itself keeps the two apart. If the JSON report cannot be read, ASH rates each result from its rule's SARIF level instead, and logs a warning. That level cannot tell CRITICAL from HIGH, so `error` becomes CRITICAL, the more severe reading; `warning` becomes MEDIUM, `note` LOW and `none` INFO. With ASH's default `severity_threshold` of `MEDIUM`, CRITICAL, HIGH and MEDIUM findings fail the scan.

## Exit status

ASH runs KICS with `kics scan --ignore-on-exit=results`, so a scan that finds things exits 0. Only an engine error exits non-zero (126 for an engine error, 70 for a remediation error, 130 for an interrupt), and any exit other than 0 fails the scan even when a report is on disk. KICS' output and logs can quote the scanned files, so a failure message names the log file instead of quoting it.

## What the scanned tree can still hide

KICS reads `# kics-scan ignore` and `# kics-scan disable=<query-id>` comments in the files it scans, and v2.1.20 has no flag that turns them off. A repository that carries those comments hides the findings they cover from this scanner, and ASH does not count them as suppressed. Review them in the tree, and use [ASH suppressions](../../../concepts/suppressions.md), which are reported and counted, to tune findings.

## Suppressions

ASH suppressions by rule, path and line work as for any scanner. The rule is the KICS query id:

```yaml
global_settings:
  suppressions:
    - rule_id: 38c5ee0d-7f22-4260-ab72-5073048df100
      path: infra/public-assets.tf
      line_start: 3
      line_end: 3
      reason: a public website bucket, reviewed
```

Package-scoped and symbol-scoped suppressions do not apply: no KICS finding names a package or a symbol.

## Offline and air-gapped use

The queries are installed with the binary and `kics scan` reads only the files it is given, so it behaves the same offline. Install it before going offline. The three requests under "What KICS sends" are turned off whether ASH runs online or offline, so an air-gapped run makes none that leaves the machine. The scanner sandbox, when it is on, grants KICS no network as well; it is off by default.

## License

KICS is Apache-2.0 licensed. ASH does not install or redistribute KICS or its queries: you install both yourself, as [Installing KICS](#installing-kics) describes.
