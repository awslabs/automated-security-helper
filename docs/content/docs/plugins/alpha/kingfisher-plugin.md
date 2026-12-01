# Kingfisher (community plugin)

[Kingfisher](https://github.com/mongodb/kingfisher) finds secrets in files. It is maintained by MongoDB and licensed Apache-2.0. ASH runs it as `kingfisher scan` over the scan target: the files as they are on disk, not git history, which is what ASH's builtin gitleaks and detect-secrets scanners read too. The flags ASH passes were checked against v2.19.1.

## Enabling it

Kingfisher is a community plugin that ships with ASH. Its plugin module is loaded only when you list it, so an `ash scan` that does not list it is unchanged: no row in the results, the summary, the reports or the SARIF.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_kingfisher_plugins
```

<!-- doctest: illustrative reason="runs a full scan, which needs every scanner installed" -->
```bash
# For one run
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_kingfisher_plugins
```

Only the operator can load this module. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy ([What a delivered config cannot set](../../../how-to/mcp-server.md#what-a-delivered-config-cannot-set)). The exception is a module that the operator's own list names, or whose package it names: ASH keeps the file's entry for it. Kingfisher sends candidate credentials to the providers that issued them once the operator turns validation on, and never in an offline scan ([Live validation](#live-validation)). Name the module with `--ash-plugin-modules`, `ASH_PLUGIN_MODULES`, `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_kingfisher_plugins"]'`, or a config file outside every git checkout and the scanned directory, passed with `--config`.

With the module listed, `kingfisher` runs by default, like every other scanner. `scanners.kingfisher.enabled: false` turns it off again, and `--scanners` and `--exclude-scanners` select it as they select any scanner. `--scanners kingfisher` without the module listed is refused, with a message naming the module to add. If the tool is not installed, the scanner is reported `MISSING` and the scan exits 1 (the incomplete-scan gate).

Kingfisher runs beside the builtin secret scanners, not instead of them, so a secret more than one of them finds is reported once by each.

## Installing Kingfisher

ASH pins Kingfisher v2.19.1 in `utils/tool_downloads.py`, so `ash dependencies install --config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_kingfisher_plugins"]' --tool kingfisher` downloads the release archive for your platform and refuses a digest mismatch (archive and executable both), and the ASH container image installs it the same way. A `kingfisher` already on `PATH` is left alone; ASH's flags were checked against v2.19.1. If no binary is found, the scanner is reported `MISSING` and the scan exits 1 (the incomplete-scan gate).

## What is scanned

**Links leaving the tree**: Kingfisher follows no link while it walks, to a file or to a directory, so ASH gives it no exclusion for one and refuses nothing for one, with two exceptions. The first is a `.git` link. Kingfisher's repository audit opens what a link named `.git` leads to, and reads a repository's HEAD and shallow state through links, so ASH does not run it on a directory holding a link, at any depth, whose target is outside that directory and that is named `.git` or lies inside a directory named `.git` (compared without regard to case): kingfisher is then `ERROR`, the error names the link, and Kingfisher is not started. A `.git` link that stays inside the directory counts when the directory it leads to holds such a link: with `.git` leading to `gitdata`, a link `gitdata/HEAD` whose target is outside is read as `.git/HEAD`, and the error names the link and the path Kingfisher reads it by. Remove the link, or exclude kingfisher for that scan. In a `git worktree` checkout, whose `.git` is a file naming the main repository's git directory, Kingfisher reads that repository's git data. ASH does not refuse that case. The second is a link of any name that ASH cannot finish checking for the first. ASH checks each link that leaves the directory at the path where ASH found it and at every path a link to a directory inside the directory gives it, and that search follows at most `MAX_LINK_DEPTH` links in one chain and at most `MAX_REACHING_PATHS` paths in all for the directory (both in `utils/link_exclusions.py`). When the search goes over either bound, ASH cannot tell whether Kingfisher reads the link: kingfisher is then `ERROR`, the error names the link and the bound, and Kingfisher is not started. Remove or rename the links inside the directory, or exclude kingfisher for that scan. This is read from the source of Kingfisher v2.19.1, not measured with a run.

Kingfisher is handed the whole target and walks it itself. Its rules are compiled into the binary. A finding is reported at the file and line. ASH passes `kingfisher scan --redact`, which makes Kingfisher write the matched text as `[REDACTED:<hash>]`, and rewrites a region snippet that is not in that form to `REDACTED`. Any other snippet on a Kingfisher result, a context region's snippet included, is masked whole by ASH's report-wide secret masking before results are saved or reported.

ASH's own output directory sits inside the source tree by default, so Kingfisher reads it; ASH drops every result under it, except for a file the repository committed there. Where git cannot list the files it tracks, because the scan is outside a git checkout or git could not read the repository, ASH reads the directory as holding no committed file and drops every result under it.

Every run carries these flags, none of them configurable except where the validation section says so:

| Flag | Why |
|---|---|
| `kingfisher scan --no-validate` | Kingfisher checks each finding against the provider's live API by default, which sends the candidate credential to a third party. See [Live validation](#live-validation). |
| `kingfisher scan --no-update-check` | Kingfisher does not look for a newer release itself. |
| `--quiet` | No progress output. |
| `kingfisher scan --redact` | Secrets are hashed in the report. |
| `kingfisher scan --no-ignore` | Inline ignore directives in the scanned files hide nothing from ASH, where suppressions are reported and counted. |
| `kingfisher scan --git-history=none` | Scan the working tree, not commit history. |
| `--format=sarif --output=<file>` | SARIF is the format ASH reads. Kingfisher's own help marks it experimental. |

Kingfisher does not read a `kingfisher.yaml` unless it is given `--config`, which ASH never passes, so the scanned repository does not choose the rules.

## Configuration

```yaml
scanners:
  kingfisher:
    enabled: true
    options:
      # Let Kingfisher validate each finding against the provider's live API.
      # Operator only. Off, or in an offline scan, ASH passes --no-validate and
      # no credential leaves the host.
      validate_credentials: false
      # Seconds for the whole Kingfisher scan (default 1800; null for no limit).
      scan_timeout: 1800
      # Scanner-level severity threshold override: ALL, LOW, MEDIUM, HIGH,
      # CRITICAL, or null for the global threshold.
      severity_threshold: null
```

## Live validation

Validation is Kingfisher's default: it contacts the issuer of each credential it matched (a cloud provider, a SaaS API) to see whether the credential works. ASH turns it off, because that sends what may be a live secret from the scanned tree to a third party, and the scanned repository must not be able to cause that.

`validate_credentials: true` removes `kingfisher scan --no-validate`. Like the options of the other community plugins that widen what a scan does, it is used only when the operator sets it, with `--config-overrides` or in a config file outside every git checkout and the scanned directory. Set in a config inside one, it is ignored with a warning and Kingfisher still runs with `kingfisher scan --no-validate`. An MCP client cannot configure Kingfisher at all: its whole section, `/scanners/kingfisher/**`, is denied to every client, as for each scanner that can send data off the host. For a client the outcome is a refusal: the denial refuses its setting first, so the setting never reaches the scanner's own clause that ignores it with a warning, which stays as a second layer. The scanner sandbox grants Kingfisher no network when it is on unless the operator's `sandbox.network_scanners` names `kingfisher`, and `sandbox.mode` is off by default, so validation requests go out once the operator turns validation on, the scan is online, and either the sandbox is off or `sandbox.network_scanners` names `kingfisher`. In an offline scan Kingfisher never validates: ASH passes `kingfisher scan --no-validate` whatever `validate_credentials` says.

With validation on, Kingfisher exits 205 when a credential is confirmed live; ASH treats that as a successful scan, as it does 0 (nothing found) and 200 (something found).

## Severity

Every result is `error` in SARIF and CRITICAL in ASH, and `issue_severity` and the SARIF level agree: each rule says a credential of one kind is present, and an exposed credential is the same severity whichever provider issued it. Kingfisher's own SARIF level follows its confidence (`note` for low, `warning` for medium, `error` for high); ASH does not let that lower the rating. With ASH's default `severity_threshold` of `MEDIUM`, every finding fails the scan.

## Exit codes

| Exit code | Meaning | ASH |
|---|---|---|
| 0 | nothing found | success |
| 200 | something found | success |
| 205 | a credential was confirmed live | success |
| 3 | nothing to scan | the scan fails |
| anything else | Kingfisher failed | the scan fails, even if a report is on disk |

## Suppressions

ASH suppressions by rule, path and line work as for any scanner. Kingfisher's rule ids look like `betterleaks.github-pat`:

```yaml
global_settings:
  suppressions:
    - rule_id: betterleaks.github-pat
      path: tests/fixtures/example.py
      line_start: 4
      line_end: 4
      reason: a documented example value, not a credential
```

Package-scoped and symbol-scoped suppressions do not apply: no Kingfisher finding names a package or a symbol.

## Offline and air-gapped use

With `kingfisher scan --no-validate` and `kingfisher scan --no-update-check`, Kingfisher reads only the files it is given and its rules are compiled into the binary, so a scan with validation off behaves the same offline. Install it before going offline. Validation needs network access to each credential's issuer, so it never runs in an offline scan: under `ash scan --offline`, with `ASH_OFFLINE=YES`, or with `scanners.kingfisher.options.offline: true`, ASH passes `kingfisher scan --no-validate` whatever `validate_credentials` says, and one INFO line in the scan log says the option was not used.

## License

Kingfisher is Apache-2.0 licensed. The ASH container image redistributes the pinned release binary, so it carries the repository `LICENSE` at the pinned commit and the release archive's `NOTICE` files beside it (the `kingfisher` entry in `THIRD_PARTY_LICENSES`); an `ash dependencies install` outside the image stages the same files. Nothing of Kingfisher is shipped in the ASH Python package itself.
