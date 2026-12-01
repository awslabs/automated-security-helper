# ggshield (community plugin)

[ggshield](https://github.com/GitGuardian/ggshield) is the command line client of GitGuardian, a hosted secret detection service. ASH runs it as `ggshield secret scan path --recursive` over the scan target and reads the SARIF it writes. ASH pins ggshield 1.56.1.

> **ggshield uploads the files it scans.** Unlike the builtin `gitleaks` and `detect-secrets` scanners, the detection happens on GitGuardian's servers: the content of every file ggshield reads is sent to the GitGuardian API. GitGuardian states that it keeps call metadata and does not store file content; ASH does not verify that. Enable this scanner only for code you are allowed to send to a third party.

## Enabling it

Two steps, both explicit. Listing the module makes the scanner available. It stays off until you enable it, and it does not run without an API key.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_ggshield_plugins

scanners:
  ggshield:
    enabled: true
```

<!-- doctest: illustrative reason="runs a full scan and calls the GitGuardian API" -->
```bash
export GITGUARDIAN_API_KEY=<your key>
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_ggshield_plugins --config-overrides 'scanners.ggshield.enabled=true'
```

Only the operator can load this module, because the scan uploads the scanned files. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy ([What a delivered config cannot set](../../../how-to/mcp-server.md#what-a-delivered-config-cannot-set)). The exception is a module that the operator's own list names, or whose package it names: ASH keeps the file's entry for it. Name the module with `--ash-plugin-modules`, `ASH_PLUGIN_MODULES`, `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_ggshield_plugins"]'`, or a config file outside every git checkout and the scanned directory, passed with `--config`.

The gate:

- **No key, no scan.** Without `GITGUARDIAN_API_KEY` in the environment the scanner is reported `MISSING`, with a message that names the variable, and the scan exits 1 (the incomplete-scan gate), so a scan never reads as clean because nothing was checked. A blank value counts as unset. ASH does not read the credentials `ggshield auth login` stores.
- **Network required.** Every scan calls the GitGuardian API. Under `ASH_OFFLINE` the scanner is skipped. Under `--sandbox` the scanner gets network access (it declares that it needs one, but a `sandbox.network_scanners` list that leaves out `ggshield` withholds the network from it: the operator's list replaces the declarations, and a list in a config file inside a git checkout or the scanned directory can only take a network away; ASH still starts the scanner, without a network) and the sandbox's environment allowlist (`PATH`, `TZ`, the locale, terminal and color settings, `VIRTUAL_ENV`, `JAVA_HOME`, `GEM_HOME`, `GEM_PATH`, `SYSTEMROOT`, names starting with `ASH_`, `UV_`, `PYTHON` or `LC_`, and the variables `sandbox.environment` lists, by default the proxy settings and certificate bundle paths), plus the `GITGUARDIAN_` variables it declares, `GITGUARDIAN_API_KEY` by name.
- **Nothing ASH was told to leave out is uploaded.** For a source target ggshield is always given a copy of the files ASH may send, in a directory outside the tree, and never the tree itself. The copy holds the files of ASH's scan set, so a file that a `.gitignore` or `.ignore` file, or another exclusion of ASH's own, leaves out is not sent, and it holds no link and no `.git` entry; the paths in the report are mapped back to the tree's. With `--mode precommit --staged` the copy holds the working-tree copy of each staged file the scan set keeps. Under the pre-commit framework, which stashes unstaged changes around the hooks, that is the staged content. An untracked file is not copied. When no file is left to send, ggshield is not started and its row is `SKIPPED`. A file in the run's scope that ASH cannot inspect (its link check or its resolve fails, with a permission error, say) is not left out unseen: ASH cannot tell what it is, so it is recorded as not evaluated, which makes the row `ERROR` naming it. The scope of a whole run is every file of the scan set, and under `--mode precommit --staged` the staged files, so a file that is not staged is not recorded. When no file is left to send and at least one entry in the scope could not be inspected, the run is refused, with the number of entries in the error, and its row is not `SKIPPED`. ASH does not narrow what ggshield is given by `global_settings.ignore_paths` (it applies them to the findings after the scan; `--ignore-suppressions` lifts them from the findings, not from the upload), so a run is refused, with the reason in the error, when `global_settings.ignore_paths` is set, or when ASH's own output directory is inside the scanned tree (pass `--output-dir` with a directory outside the tree). A run is also refused when the files to send hold a file under an earlier run's `.ash/ash_output` that ASH scans. ASH leaves that directory out only when git lists the repository above it, so outside a git checkout, say, the error names the directory, and removing it, or listing it in `.gitignore` or `.ignore` with `honor_ignore_files` on, lets ggshield run. It is refused too when git does name the directory but does not list a file to send under it as tracked there: a scan set built while git did not answer holds an earlier run's untracked files, and git has answered by the time the copy is staged. The error then names the directory and the number of such files. Only `.ash/ash_output` under the scanned directory and under the working directory is recognized as an earlier run's output; a directory with another name is sent like any other.
- Your API key is not written to the scan log.

The `GITGUARDIAN_INSTANCE` and `GITGUARDIAN_API_URL` variables that select a self-hosted or EU GitGuardian instance reach ggshield too. The address and the key come from the environment ASH runs in alone: ASH ignores a `.env` file and any ggshield configuration file in the scanned tree (see "What is scanned").

## Installing ggshield

ggshield is a Python package and ASH runs it through `uv`.

- **Container mode and local mode:** `ash dependencies install --tool ggshield`, with the module listed in `ash_plugin_modules` (or added with `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_ggshield_plugins"]'`), installs the pinned release with `uv tool install`. An existing `ggshield` on `PATH` is used as well.
- **Nix mode:** the flake does not supply ggshield. Install it with `ash dependencies install`, or have it on `PATH`.

## What is scanned

**Links leaving the tree**: a source target is given a copy of the files ASH may send, which holds no link (see "Nothing ASH was told to leave out is uploaded" above), so what follows applies to a non-source target only: the converted files, which ggshield walks itself. ggshield reads a link to a file and sends what it leads to, under the link's own name, and it enters no symlink to a directory. It has an exclusion that names one path, so ASH passes `ggshield --exclude=//<path>` for each link to a file whose target is outside the scanned directory, a link to a file that is not there included. That leaves the link out before ggshield opens any file. A link to a directory needs nothing, and neither does a link whose target stays inside the directory. ASH names each such link itself and does not count on ggshield's own list of skipped directories, which a release can change, so the interpreter link in a virtual environment is named too and does not stop the scan. Off Windows, two cases stop it: ggshield is then `ERROR`, the error names the link, and ggshield is not started. One is a link whose path holds a `*`, because no pattern can name a path with a `*` in it exactly. The other is a link with a sibling named like the link plus a line break, because the pattern that leaves the link out would leave that file out too. Rename or remove the link or the sibling, or exclude ggshield for that scan. On Windows ASH passes no exclusion and refuses the directory for any link that leaves it, to a file or to a directory, with the same error naming the link. ggshield's walk can enter a junction there, which is a link to a directory, and the pattern ASH writes for a link to a file cannot match a Windows path, so neither kind of link could be kept out of what ggshield uploads. The check reads no ignore file. A directory with a great many such links makes a slower scan, since ggshield tests every pattern against every file it walks. This is read from the source of ggshield 1.56.1, not measured with a run, and the Windows rule was not run on Windows.

ggshield is handed one scan path, as an absolute path, and walks it itself, skipping what its built-in defaults exclude (its `.git` and `node_modules` style wildcards). For a source target that path is the copy of the files ASH may send, never the tree. The copy is made in a new directory under ASH's own scratch directory in `TMPDIR`, outside the scanned directory and the output directory, and is removed when the scan ends. ggshield is not run, with the reason in the error, when that directory would be inside either of them, as when `TMPDIR` is inside the tree or other accounts can write it: set `TMPDIR` to a directory outside both that only your account can write. A run that is killed (with SIGKILL, or SIGTERM) leaves its copy behind. On Linux and macOS, each later ggshield run removes such copies: the user's own `ash-ggshield-scan` directories, in an `ash-tool-config-*` directory under `TMPDIR`, that no running scan holds and that were last modified longer ago than the scan timeout (`scanners.ggshield.options.scan_timeout`, 1800 seconds by default, or an hour when it is null). On Windows, remove them yourself. The invocation the report records names the scanned directory, not the copy. For another target, the converted files, the path is the target itself. ASH passes `ggshield --all-secrets` so that findings ggshield would discard by its own ignore reasons still reach ASH, where suppressions are reported and counted. It does not pass `ggshield --ignore-known-secrets`, `ggshield --use-gitignore` or `ggshield --exit-zero`, and it passes `ggshield --exclude` only for the links above.

ggshield reads two kinds of file from where it runs, and either can move the address its files and your API key are sent to, or hide findings: a `.env` file, which it loads over the environment, and a `.gitguardian.yaml`, which it reads from your home directory and from the project root of its working directory. ASH takes the address and the key from the environment it runs in alone, so a repository cannot change them. It runs ggshield from a new empty directory outside the scanned tree, sets `GITGUARDIAN_DONT_LOAD_ENV=1` so no `.env` file is loaded from anywhere, and passes `-c` with an empty configuration file it wrote outside the tree, so no `.gitguardian.yaml` of the scanned repository, of the working directory or of your home directory is read. It also passes `ggshield --no-check-for-updates`, so ggshield does not ask GitHub for its latest release when it exits. If no directory outside the scanned tree can be made for ggshield to run in (a `TMPDIR` that other accounts can write, with ASH's output directory inside the tree), the run is refused, with the reason in the error; set `TMPDIR` to a directory only your account can write, or pass `--output-dir` with a directory outside the tree. To use a self-hosted or EU GitGuardian instance, set `GITGUARDIAN_INSTANCE` or `GITGUARDIAN_API_URL` in the environment ASH runs in; the default is GitGuardian's own dashboard. This is read from the source of ggshield 1.56.1, not measured with a run. Locations in the report are mapped back to source-relative paths.

The report holds no secret value: ggshield writes the detector name, the match types and positions, and a hash fingerprint. ASH overwrites a region snippet with `REDACTED`. Any other snippet on a ggshield result, a context region's snippet included, is masked whole by ASH's report-wide secret masking before results are saved or reported.

## Configuration

```yaml
scanners:
  ggshield:
    enabled: false # true to opt in
    options:
      # Version constraint for the ggshield install, in pip requirement syntax.
      # Unset, ASH uses the release the report reader was written against.
      tool_version: null
      # Seconds allowed for the install.
      install_timeout: 300
      # Seconds for the whole ggshield scan (default 1800; null for no limit).
      scan_timeout: 1800
      # Scanner-level severity threshold override: ALL, LOW, MEDIUM, HIGH,
      # CRITICAL, or null for the global threshold.
      severity_threshold: null
```

The plugin has no option that reads a file from the scanned tree or hides findings, so no option is restricted to the operator. An MCP client cannot configure ggshield at all, because the scanner uploads the files it scans: its whole section, `/scanners/ggshield/**`, is denied to every client, as for each scanner that can send data off the host.

## Exit status

ggshield exits 0 when it finds nothing and 1 when it finds secrets; ASH accepts both. 2 (usage), 3 (authentication error), 4 (GitGuardian unavailable) and 128 (unexpected error) fail the scan with a message that names the cause. ggshield's own error output is kept in the scanner's log file and is not copied into the scan's errors, because it can quote the scanned tree. A run that writes no report, or a report ASH cannot read, fails the scan.

## Severity

ggshield results carry no severity of their own. Every result is `error` in SARIF and CRITICAL in ASH: each one says a secret of one detector's kind is present, which is how ASH rates the builtin `gitleaks` scanner too. With ASH's default `severity_threshold` of `MEDIUM`, every finding fails the scan.

## Suppressions

ASH suppressions by rule, path and line work as for any scanner. The rule is the detector's display name, which is what ggshield writes as the SARIF rule id:

```yaml
global_settings:
  suppressions:
    - rule_id: Generic High Entropy Secret
      path: tests/fixtures/example.py
      line_start: 4
      line_end: 4
      reason: a documented example value, not a credential
```

Package-scoped suppressions do not apply: no ggshield finding names a package. Symbol-scoped suppressions (a function or class) do apply to a finding in a source file ASH can parse, because ASH matches them on the finding's file and lines and every ggshield finding carries both; a finding in any other file never matches one. A `.gitguardian.yaml` in the scanned tree is not read (see "What is scanned").

## Offline and air-gapped use

This scanner cannot run offline: every scan calls the GitGuardian API. Under `ASH_OFFLINE` it is skipped. Use the builtin `gitleaks` or `detect-secrets` scanners, or the Betterleaks plugin, where scanned files must stay on the host.

## License

ggshield is MIT-licensed. ASH installs it from PyPI with `uv`, pinned to 1.56.1 (the release its license read was made on); the ASH container image pre-installs it at that version and ships the wheel's `LICENSE` beside it (the `ggshield` entry in `THIRD_PARTY_LICENSES`). The GitGuardian service it calls has its own terms of use.
