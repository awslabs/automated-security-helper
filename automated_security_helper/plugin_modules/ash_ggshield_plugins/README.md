# ASH ggshield Plugin

[ggshield](https://github.com/GitGuardian/ggshield) is GitGuardian's command line client. ASH runs `ggshield secret scan path` over the scan target and reads the SARIF it writes.

**ggshield sends the files it scans to the GitGuardian API.** The detection runs on GitGuardian's servers, so this scanner needs the network and a GitGuardian API key, is off by default, and does not run without the key.

## Enabling

This plugin ships with ASH and is loaded only when its module is listed. Listing it makes the scanner available; turning it on is a second, explicit step, because the scan uploads your files.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_ggshield_plugins

scanners:
  ggshield:
    enabled: true
```

Only the operator can load this module, because the scan uploads your files. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy. Name the module with `--ash-plugin-modules`, `ASH_PLUGIN_MODULES`, `--config-overrides`, or a config file outside every git checkout and the scanned directory.

Export the key before the scan:

<!-- doctest: illustrative reason="needs a GitGuardian API key" -->
```bash
export GITGUARDIAN_API_KEY=<your key>
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_ggshield_plugins --config-overrides 'scanners.ggshield.enabled=true'
```

Without `GITGUARDIAN_API_KEY` the scanner is reported as unavailable, with a message naming the variable. ASH does not read the credentials `ggshield auth login` stores. Under `ASH_OFFLINE` the scanner is skipped. ASH refuses to run it when ASH's own output directory is inside the scanned tree, when `global_settings.ignore_paths` is set (also under `--ignore-suppressions`), or when the files to send hold a file under an earlier run's `.ash/ash_output` that ASH scans, or a file that git does not list as tracked under one that git names, because ggshield would upload those files. For a source target ggshield is always given a copy of the files ASH may send, never the tree itself.

## Installing the tool

ggshield is a Python package that ASH runs through `uv`. ASH pins the release it was written against (1.56.1; `options.tool_version` overrides it).

<!-- doctest: illustrative reason="downloads and installs the scanner's tool" -->
```bash
ash dependencies install --config-overrides "ash_plugin_modules+=[automated_security_helper.plugin_modules.ash_ggshield_plugins]" --tool ggshield
```

## Configuration

```yaml
scanners:
  ggshield:
    enabled: false # true to opt in
    options:
      # Version constraint for the ggshield install, in pip requirement syntax.
      tool_version: null
      # Seconds allowed for the install.
      install_timeout: 300
      # Seconds for the whole ggshield scan (default 1800; null for no limit).
      scan_timeout: 1800
      # Scanner-level severity threshold override.
      severity_threshold: null
```

## Files in the scanned tree that ggshield would read

ggshield loads a `.env` file and a `.gitguardian.yaml` from where it runs, and either can change where it sends your files and your API key. ASH takes the address and the key from the environment it runs in alone. It runs ggshield in a new empty directory outside the scanned tree, sets `GITGUARDIAN_DONT_LOAD_ENV=1` so no `.env` file is loaded, and passes `-c` with an empty configuration file and `ggshield --no-check-for-updates`. If no directory outside the tree can be made for ggshield to run in, ASH does not run it and the error says why; set `TMPDIR` to a directory only your account can write, or pass `--output-dir` with one outside the tree. For a self-hosted or EU GitGuardian instance, set `GITGUARDIAN_INSTANCE` or `GITGUARDIAN_API_URL` in the environment ASH runs in.

## Links leaving the tree

A source target is given a copy of the files ASH may send, which holds no link and no `.git` entry, so what follows applies to a non-source target only: the converted files, which ggshield walks itself. ggshield reads a link to a file and sends what it leads to, under the link's own name, and enters no symlink to a directory. ASH passes `ggshield --exclude=//<path>` for each link to a file whose target is outside the scanned directory, so the file it leads to is not sent, and passes nothing for a link to a directory or for a link that stays inside. It does not run ggshield, and the error names the link, when a link's path holds a `*`, which no pattern can name exactly, or when a sibling is named like the link plus a line break, which the same pattern would leave out too. On Windows none of this holds: ggshield's walk can enter a junction, which is a link to a directory, and its exclusion pattern cannot match a Windows path. ASH does not run ggshield on a directory that holds any link leaving it there, to a file or to a directory, and the error names the link.

## Documentation

Severity, the opt-in gate, what is uploaded, suppressions and every option: [the ggshield plugin page](https://awslabs.github.io/automated-security-helper/docs/plugins/community/ggshield-plugin/).
