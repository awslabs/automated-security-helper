# Advanced Usage

This guide covers advanced features and usage patterns for ASH v3.

## Execution Modes

ASH v3 supports four execution modes:

### Local Mode

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
ash scan --mode local
```

- Runs the scan in the local Python process
- Runs every enabled scanner, using the scanner tools installed on this machine; a
  scanner whose tool is missing is reported `MISSING`
- `--python-only` limits the scan to the scanners that need nothing but Python
- Ideal for quick checks during development

### Tools inside the scanned directory

ASH does not start a scanner or any other tool that it finds inside the directory it
is scanning. `uv run ash scan --source-dir .` puts the repository's `.venv/bin` first on `PATH`,
and `npm run` does the same with `node_modules/.bin`, so under either a scanner
installed in the project, such as a `bandit` or `semgrep` dependency, is part of the
repository being scanned. ASH skips it and uses the next copy on `PATH`, or the one
`uv tool` installs. If there is none, the scanner is reported as MISSING, with the
in-tree path in its `missing_reason`, in the log, and in the message the incomplete
scan exits with.

ASH also never finds a tool through the working directory: not through an empty, `.`
or relative `PATH` entry, and on Windows not through the working directory that
`CreateProcess` and `shutil.which` search first. Tools on ordinary absolute `PATH`
entries are found, including Homebrew, nix profiles, uv and pipx shims,
asdf and mise shims, conda, Program Files, scoop and Chocolatey. Programs ASH and its
scanners start are given a `PATH` without the scanned directory's entries, unless you
allow in-tree tools.

To run tools from inside the scanned directory, pass `--allow-in-tree-tools` (or set
`"allow_in_tree_tools": true` in a `--cli-json-input` document), or set
`ASH_ALLOW_IN_TREE_TOOLS` to `1`, `true`, `yes` or `on`. ASH then uses them and logs a
warning naming each one.
This also covers the scanner sandbox's own programs (`bwrap`, `firejail`, `readlink`
and `true`). A
repository's configuration file cannot turn this on, and `ash mcp` ignores both: an
MCP client's scans never run a tool from inside a scanned or delivered directory, so
for MCP use, install scanners outside the repository. See
[Troubleshoot](../how-to/troubleshoot.md#a-scanner-is-missing-because-it-was-found-only-inside-the-scanned-tree)
for the message and the fixes.

### Container Mode

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
ash scan --mode container
```

- Builds the ASH container image and runs the whole scan inside it
- Provides full scanner coverage, because the image has every scanner tool installed
- Requires a container runtime (Docker, Podman, etc.)
- Ideal for comprehensive scans

### Precommit Mode

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
ash scan --mode precommit
```

- A local scan that runs only bandit, detect-secrets, checkov, cdk-nag and npm-audit,
  plus any scanners named with `--scanners`
- Simplified output and no progress display
- Scans the whole source directory, not only staged or changed files; add
  `--changed-files-only` to report only the findings in changed files (every file
  is still scanned)
- In workspace mode it changes only the output; it does not narrow the scanner set
- Ideal for git hooks and quick CI checks

### Nix Mode

<!-- doctest: illustrative reason="needs Nix" -->
```bash
ash scan --mode nix
```

- Runs the scan inside `nix develop`, whose shell supplies every scanner at a pinned
  version
- Always runs offline
- Linux and macOS; on Windows, run it in WSL2
- See [Nix mode](../how-to/install.md#nix-mode)

## How ASH gets each tool

In local mode, ASH runs the scanner tools installed on your machine. This table says
where each one comes from:

| Scanner | Tool | How you get it |
|---|---|---|
| actionlint | `actionlint` | `ash dependencies install` downloads a pinned release |
| bandit, checkov, semgrep, cfn-lint, zizmor | same name | ASH installs them with `uv tool` during a scan, or `ash dependencies install` does it ahead of time |
| cdk-nag | Python packages and Node.js | the `cdk` extra (see [Install ASH](../how-to/install.md#extras)), plus Node.js |
| cfn-guard | `cfn-guard` and the Guard Rules Registry rules | `ash dependencies install` downloads both |
| cfn-nag | `cfn_nag_scan` | `ash dependencies install` runs `gem install cfn-nag`, which needs Ruby and a C compiler |
| detect-secrets | Python library | part of ASH |
| gitleaks, grype, opengrep, syft, trivy | same name | `ash dependencies install` downloads a pinned release |
| npm-audit | `npm` | install Node.js; a `yarn.lock` or `pnpm-lock.yaml` also needs yarn or pnpm |

The `jupyter` converter, which converts notebooks for the scanners, uses `nbconvert`,
installed with `uv tool` like bandit. The opt-in alpha scanners (ferret-scan,
snyk-code, and trivy-repo) are covered in
[Alpha plugins](plugins/alpha/index.md).

## Where ASH looks for a tool

ASH looks up each program it starts, scanners and `uv` included, in this order:

1. The directories on your `PATH`, in order. ASH uses only absolute entries: an empty
   entry, `.`, or a relative directory is skipped, and a command is never found
   through the current working directory. On Windows, ASH tries the names with
   `.exe`, `.bat`, and `.cmd` before the bare name.
2. ASH's bin directory: the directory in `ASH_BIN_PATH`, or `~/.ash/bin` if it is not
   set or is empty. This is where `ash dependencies install` puts tools, so you do not
   need to add it to `PATH`. A `~` at the start of the value is expanded. A relative
   `ASH_BIN_PATH` is not used: ASH logs a warning that names it and uses `~/.ash/bin`,
   for lookups and for `ash dependencies install` alike.
   `~/.ash/bin`, and a `~` in `ASH_BIN_PATH`, need a usable home directory: `HOME`
   when it is set to an absolute path, or, when `HOME` is not set, the home in your
   passwd entry if that is absolute (on Windows, the profile directory). With `HOME`
   empty or relative, or unset with no absolute home in the passwd entry, ASH logs a
   warning and uses nothing under `~`, so this step uses only an absolute
   `ASH_BIN_PATH`.
3. `/usr/local/bin`, except on Windows.

Only an executable file counts. In each of these directories, a file of the tool's name
without the execute bit, or a directory of that name, is skipped and the search goes on;
on Windows, the name's suffix decides instead. ASH remembers a path it finds, for the
current `PATH` and `ASH_BIN_PATH`, and looks again when either changes, or when that
file has been removed or has lost its execute bit. A tool it does not find is looked for
again on every lookup, so one installed after a lookup missed it is found by the next.

For a tool ASH runs with `uv tool run`, such as bandit, the file found first, `uv` or
the tool's own program, stays the one used: when it is removed, ASH logs an error naming
it and counts the tool as missing, and looks for another copy only when `PATH` or
`ASH_BIN_PATH` changes.

For `uv`, ASH first takes the copy installed with it. ASH depends on the `uv` package,
so its environment holds a `uv` beside the Python interpreter, in the interpreter's
scripts directory, or where `pip install --prefix`, `pip install --user`, or
`pip install --target` put the package. Only when there is none does ASH look for
`uv` in the order above.

During a scan, a copy found inside the scanned directory is skipped, and the lookup
goes on to the next one: see
[Tools inside the scanned directory](#tools-inside-the-scanned-directory).

## Install tools with `ash dependencies install`

<!-- doctest: illustrative reason="downloads scanner tools from GitHub releases and PyPI" -->
```bash
ash dependencies install
```

For each scanner, converter, and reporter that has an install step, it:

- downloads the pinned release of actionlint, cfn-guard (with the rules it evaluates),
  gitleaks, grype, opengrep, syft, and trivy, and checks each program's download against
  the SHA256 that ASH pins.
- installs bandit, checkov, semgrep, cfn-lint, zizmor, and nbconvert with
  `uv tool install`, within each scanner's accepted version range. These come from the
  package index uv is configured with, PyPI by default, and ASH checks no digest for
  them. See [uv settings](#uv-settings) for the uv configuration they read.
- runs `gem install cfn-nag`, which needs Ruby and a C compiler (on Windows, a Ruby
  DevKit). The gem is the version ASH pins, from the gem sources Ruby is configured
  with, and ASH checks no digest for it either.
- for cdk-nag, installs the `cdk` extra's packages (aws-cdk-lib, cdk-nag, and
  constructs) into ASH's own environment.

`--tool` installs only the tools you name, such as `ash dependencies install
--tool grype --tool syft`, and `--bin-path` chooses the directory they are
installed into. A relative `--bin-path` is read against the directory you run the
command in. A scan looks for tools in a `--bin-path` directory only when
`ASH_BIN_PATH` names it, and the command prints how to set that. The command records
each install in a receipt under `~/.ash`, which a later install checks the tool
against, so with no usable home directory it installs nothing, even with `--bin-path`,
and exits with code 3, saying why.

An unknown name stops the command with exit code 2: it names the unknown tool and
lists the ones it knows, installs nothing, and starts no program.

<!-- doctest: run expect-exit=2 -->
```bash
ash dependencies install --tool gryp
```

See [`ash dependencies install`](../reference/cli.md#dependencies-install) for every
option, and [Scanners reference](../reference/scanners.md) for the per-scanner options
that change a tool's version (`tool_version`) or how long an install may take
(`install_timeout`).

## Installs during a scan

When bandit, checkov, semgrep, cfn-lint, zizmor, or nbconvert is not available, ASH
installs it with `uv tool install` during the scan, and the scan takes longer. ASH
runs the uv installed with it, or else a `uv` it finds as described in
[Where ASH looks for a tool](#where-ash-looks-for-a-tool), so `uv` does not have to be
on your `PATH`. Without either, these scanners show as MISSING. Online, ASH runs these
tools through uv with their version range, so uv can contact PyPI during a scan even
when the tool is already installed.

ASH does not install scanners during a scan when:

- the scan is offline (`--offline` or `ASH_OFFLINE`). uv then runs offline, so a tool
  that is installed or in uv's cache still runs, and any other shows as MISSING.
- the scan runs in a sandbox, which is `--sandbox` with any mode but `off`. Run
  `ash dependencies install` first.

## uv settings

Every uv subcommand but `uv tool` reads a `uv.toml`, or the `[tool.uv]` table of a
`pyproject.toml`, from the working directory and its parents, and ASH's working
directory is usually the repository you scan. So ASH runs
`uv pip install --no-config`, and an install command that a plugin declares gets
`UV_NO_CONFIG=1` when it runs a uv subcommand other than `uv tool`. Those commands then
read no `uv.toml`, neither the repository's nor your own nor the system one.
`uv cache dir`, which names the cache the `uv tool` commands use, runs from the
filesystem root instead, where only an administrator can put a `uv.toml`.

The `uv tool install`, `uv tool run`, and `uv tool list` commands that ASH runs for
bandit, checkov, semgrep, cfn-lint, zizmor, and nbconvert get no such flag. uv does
not read project files for `uv tool` commands, so the scanned repository cannot
configure them, and they read your user `uv.toml` and the system one, where an operator
usually points uv at an index mirror.

## When a scanner shows MISSING

MISSING means the scanner did not run: ASH did not find its tool, found the tool only
inside the scanned directory (see
[Tools inside the scanned directory](#tools-inside-the-scanned-directory)), the
scanner's own dependency check failed, or the sandbox mode was `auto` and no sandbox
backend works on this machine. (Under a backend you name that does not work, or a
sandbox refusal of another kind, the scanner is ERROR instead.) The reason is in the
scanner's `missing_reason` in `ash_aggregated_results.json`. A MISSING scanner makes
the scan incomplete, and by default (`fail_on_incomplete_scanners`) an incomplete
scan exits 1.

For most scanners, `ash dependencies install` installs the tool. To install one
scanner's tool, name the scanner, as in `ash dependencies install --tool grype`. Four
scanners need more:

- detect-secrets ships with ASH as one of its Python dependencies. Reinstall ASH.
- cdk-nag runs in ASH's own Python and needs Node.js, which ASH does not install.
  `ash dependencies install --tool cdk-nag` installs its Python packages.
- npm-audit needs Node.js and npm, and yarn or pnpm to audit a `yarn.lock` or a
  `pnpm-lock.yaml`. ASH installs none of them.
- cfn-nag is a Ruby gem. It needs RubyGems and a C compiler (on Windows, a Ruby
  DevKit) before `ash dependencies install --tool cfn-nag` can install it. Run it
  on a Ruby built from source (3.1, 3.3 and 3.4 were tried), or run ASH with
  `--mode container`, whose image runs cfn-nag on the Ruby 3.1 package it
  installs. Homebrew's portable-ruby, the Ruby that Homebrew bundles to run
  itself, does not work (3.3.8 and 3.4.5 were tried): cfn-nag 0.8.10 loads its
  pinned psych 3, but the `Psych::Parser` it then uses is the one built into
  that Ruby, which has no public `parse` method, so every template is reported
  as one ASH could not evaluate. Homebrew's `ruby` formula has not been tried.

If you do not need a scanner, leave it out, as in `ash scan --exclude-scanners npm-audit`.
It is then recorded SKIPPED, which does not make the scan incomplete.

## Platform limits

- Windows: semgrep and opengrep are off by default. semgrep is SKIPPED even when you
  turn it on, because it publishes no Windows build. cfn-nag needs a Ruby DevKit. On
  Windows on arm64, grype, opengrep and trivy publish no build. ASH does not look for
  tools in `/usr/local/bin`.
- macOS: each release binary ASH downloads (actionlint, cfn-guard, gitleaks, grype,
  opengrep, syft and trivy) has a pinned build for Intel and Apple silicon. cfn-nag
  needs a C compiler, such as the one in the Xcode Command Line Tools.
- Linux: each of those release binaries has a pinned build for x86-64 and arm64. ASH
  downloads opengrep's glibc build on every Linux system, so on a musl-based
  distribution such as Alpine it may not run.

A SKIPPED scanner does not make the scan incomplete, so on Windows a scan does not
fail for lacking semgrep and opengrep, as long as another selected scanner runs.

## Custom Plugins

ASH v3 supports custom plugins for extending functionality:

### Creating Custom Plugins

1. Create a Python module with your plugins:

<!-- doctest: illustrative reason="a fragment of Python code that names objects defined elsewhere" -->
```python
# my_ash_plugins/scanners.py
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from pydantic import Field
from pathlib import Path
from typing import List, Literal


class MyCustomScannerConfig(ScannerPluginConfigBase):
    """Configuration for MyCustomScanner"""

    class Options:
        custom_option: str = Field(default="default", description="Custom option")


@ash_scanner_plugin
class MyCustomScanner(ScannerPluginBase):
    """Custom scanner implementation"""

    name = "my-custom-scanner"
    description = "My custom security scanner"
    version = "1.0.0"

    def scan(
        self,
        target: Path,
        target_type: Literal["source", "converted"],
        global_ignore_paths: List = [],
        config=None,
    ):
        # Implement your scanning logic here
        results = self._run_subprocess(["my-scanner", "--target", str(target)])
        return results
```

2. Add your module to ASH configuration:

```yaml
ash_plugin_modules:
  - my_ash_plugins
```

3. Use your custom scanner:

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
ash scan --ash-plugin-modules my_ash_plugins
```

## Offline Mode

For air-gapped environments:

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
# Build an offline image
ash build-image --offline --offline-semgrep-rulesets p/ci

# Run in offline mode
ash scan --mode container --offline

# On a host without network access, run the image without rebuilding it
ash scan --mode container --offline --no-build
```

Container mode builds the image before every scan unless given `--no-build`.
Without `--force`, a build upgrades the OS packages and, offline, downloads the
databases and rulesets once per UTC day, and is served from the build cache for the
rest of that day, so the first build on a new day needs network access. With
`--force`, every build does all of it again.

An offline image's databases are frozen at build time, and ASH fails a scan whose
database is past its bound: grype's 5 days (120h) after it was built, the offline
semgrep and opengrep rulesets 30 days after they were downloaded. Rebuild the image
(`ash build-image --offline`) at least that often. To scan with an older image
anyway, pass `--allow-stale-content-db` or set `content_db_staleness: warn`; the scan
then passes and every report names the stale database. See
[What happens when a database is stale](../concepts/content-databases.md#what-happens-when-a-database-is-stale).

### Which scanners run offline

Offline mode is decided when each scanner runs, from these sources in order:

1. ASH's offline mode: `--offline` on `ash scan`, `ASH_OFFLINE=true` in the
   environment, or an image built with `ash build-image --offline`. It applies to
   every scanner, and no scanner option turns it off.
2. A scanner's own `options.offline: true` (checkov, grype, opengrep, semgrep, syft,
   trivy, trivy-repo). It runs that one scanner offline while the rest of the scan
   stays online. npm-audit has the option too, and it makes npm-audit `MISSING` (or
   `SKIPPED` without a lockfile) rather than run it offline; see below.

`options.offline: false` is the default and means "follow ASH's offline mode". It does
not put a scanner back online during an `--offline` scan; `ash config init` writes
`offline: false` for every scanner that has the option, so a generated config would
otherwise undo the flag.

#### What offline mode turns off

Online and offline, trivy, trivy-repo and syft read no config file from the scanned
tree, because a `trivy.yaml` there can turn on a VEX repository download or
client/server mode and a `.syft.yaml` remote license and package lookups. trivy always
gets `--config`, naming the operator's `config_file`, else `TRIVY_CONFIG` when that is
a file outside the scanned tree, and an empty config ASH ships otherwise; syft runs from outside the tree and is given only a
`config_file` outside it.

Besides the database and rule downloads, offline mode turns off what the scanners do
over the network on their own:

- Every scanner tool process ASH starts, the version probes of its dependency check
  included, gets environment variables that turn off each tool's update, version and
  telemetry checks: semgrep's version check and metrics
  (`SEMGREP_ENABLE_VERSION_CHECK=0`, `SEMGREP_SEND_METRICS=off`), checkov's PyPI update
  check (`CKV_SKIP_PACKAGE_UPDATE_CHECK=true`), npm's update notifier
  (`npm_config_update_notifier=false`), trivy's version check and telemetry
  (`TRIVY_SKIP_VERSION_CHECK`, `TRIVY_DISABLE_TELEMETRY`), and the update checks of
  syft and grype. They also turn off the lookups a tool's own config file can enable:
  syft's remote license searches, maven lookups and vcpkg git clones, and grype's
  external sources. On a Go module syft does not run the Go toolchain
  (`SYFT_GOLANG_USE_PACKAGES_LIB=false`), and the toolchain grype runs gets
  `GOPROXY=off` and `GOTOOLCHAIN=local`, so it downloads no module and no toolchain.
  The full list is in `automated_security_helper/utils/offline_tool_env.py`. A scanner
  set offline by its own `options.offline: true` while ASH runs online gets them too,
  on its scan and on the version probes of its dependency check.
- trivy's version check and telemetry are off whatever `disable_telemetry` says, through
  `TRIVY_SKIP_VERSION_CHECK` and `TRIVY_DISABLE_TELEMETRY` rather than flags, which a
  trivy too old to know them would refuse.
- trivy-repo, and trivy when `misconfig` is in its `scanners`, do not run trivy's
  Terraform checks offline. trivy downloads the source of every `module` block a
  `.tf` file names (from the Terraform registry, with the host's `git`, or over
  HTTPS), and has no setting that stops it, so ASH passes `trivy --misconfig-scanners` with
  trivy's own default list minus `terraform`. If that list cannot be read from
  `trivy repository --help` (`trivy fs --help` for trivy), trivy's misconfiguration
  checks are skipped offline. checkov still checks Terraform. Any `git` a tool runs offline gets
  `GIT_ALLOW_PROTOCOL=file`, so it reaches no remote.
- npm-audit runs no audit, because npm, pnpm and yarn audit only against the package
  registry's advisory service: offline `npm audit --offline` reported no advisories for
  a lockfile with known ones, `pnpm audit --offline` sent the dependency list to the
  registry anyway, and `yarn npm audit` has no offline mode. Every lockfile it would
  have audited (a `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` or
  `pnpm-lock.yaml` beside a `package.json`) is listed as not scanned, with the reason, in
  `ash_aggregated_results.json` (the scanner's `inputs_not_scanned`), the console
  summary, and the "Inputs not scanned" section of `ash.summary.md` and
  `ash.summary.txt`. A workspace scan lists every project's, with workspace-relative
  paths, in each project's `inputs_not_scanned` entry in the workspace results, the
  merged summaries and the workspace console summary. When there is a lockfile, npm-audit is MISSING, as snyk-code is,
  so the scan fails under the default completeness gate (exit code 1). To scan a
  Node.js project offline without it, pass `--exclude-scanners npm-audit`. A project
  with no lockfile has nothing to audit, and npm-audit is SKIPPED.
- detect-secrets does not verify candidate secrets with their issuers, whatever the
  scanned repository's `.secrets.baseline` or any config says. See
  [What each tier may set](../concepts/trust-model.md#what-each-tier-may-set).

#### Seeding the semgrep and opengrep rule cache

Offline, semgrep and opengrep read their rules only from a local cache: the directory
named by `SEMGREP_RULES_CACHE_DIR` or `OPENGREP_RULES_CACHE_DIR`, which must contain
at least one `.yaml` or `.yml` rule file. If the variable is unset or the directory
has no rule files, that scanner is reported MISSING and the scan exits 1. ASH does not
fall back to downloading the rules.

For the container, build the image with `--offline`. The build downloads each ruleset
in `--offline-semgrep-rulesets` (space-separated, default `p/ci`) into
`/deps/.semgrep` and `/deps/.opengrep` and sets both variables:

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
ash build-image --offline --offline-semgrep-rulesets "p/ci p/python"
```

For a local scan, download the rulesets yourself while online, using the same URL the
image build uses, and record the download time in `.ash-rules-fetched-at` next to
them. ASH reads that file to hold the rules to their 30-day bound; without it, it
falls back to the oldest rule file's modification time, which a copy resets.

<!-- doctest: illustrative reason="needs the network to download rulesets" -->
```bash
export SEMGREP_RULES_CACHE_DIR="$HOME/.cache/ash/semgrep"
export OPENGREP_RULES_CACHE_DIR="$HOME/.cache/ash/opengrep"
mkdir -p "$SEMGREP_RULES_CACHE_DIR" "$OPENGREP_RULES_CACHE_DIR"
for ruleset in p/ci; do
  curl -sSf "https://semgrep.dev/c/${ruleset}" -o "$SEMGREP_RULES_CACHE_DIR/$(basename "$ruleset").yml"
done
cp "$SEMGREP_RULES_CACHE_DIR"/*.yml "$OPENGREP_RULES_CACHE_DIR/"
date -u +%Y-%m-%dT%H:%M:%SZ | tee "$SEMGREP_RULES_CACHE_DIR/.ash-rules-fetched-at" \
  > "$OPENGREP_RULES_CACHE_DIR/.ash-rules-fetched-at"

ash scan --mode local --offline
```

Copy the cache directories to the air-gapped host and export the same two variables
there. Repeat the download at least every 30 days, or the scan fails as stale.

Under `--sandbox`, the sandbox mounts the directory each variable names read-only for
its scanner, wherever it is, including under `$HOME`, which the sandbox otherwise
hides. Only the variable in ASH's own environment grants it: a rules path in a
scanner's options, which the scanned repository can set, is not mounted, and an
empty or relative value grants nothing. A variable naming a file, `/`, `$HOME` or a
directory that holds `$HOME` is not mounted either, with a warning; point it at the
rules directory itself. If semgrep or opengrep still cannot read its rules, it exits 7 and is recorded
`ERROR`, and the scan exits 1.

## Customizing Scan Phases

ASH v3 executes scans in phases:

<!-- doctest: illustrative reason="runs full scans of the current directory with every enabled scanner, which need their tools and network access" -->
```bash
# Run only specific phases (give --phases once for each phase)
ash scan --phases convert --phases scan

# Skip report generation
ash scan --phases convert --phases scan

# Include inspection phase
ash scan --phases convert --phases scan --phases report --phases inspect
```

## Using Existing Results

You can generate reports from existing scan results:

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Use existing results file
ash scan --use-existing --output-dir /path/to/results

# Generate a specific report format
ash report --format html --output-dir /path/to/results
```

## Interactive Findings Explorer

ASH v3 includes an interactive TUI for exploring findings:

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Launch the findings explorer
ash inspect findings --output-dir /path/to/results
```

A finding's detail view shows the code snippet its results hold. For a finding with
none, it shows the lines around the finding from its file, but only when the results
are in the scanned directory's `.ash/ash_output` (the default output directory), and
only from a regular file inside that directory. A hard link inside the tree counts as
a file in it, as it does for the scanners. A FIFO, a device, a path outside the
directory, a symlink that leads out of it, or results in any other directory show
"(source not shown)".

## Container Customization

### Using Alternative Container Runtimes

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
# Use Podman instead of Docker
ash scan --mode container --oci-runner podman

# Use Finch
ash scan --mode container --oci-runner finch
```

### Custom Container Images

ASH does not publish a container image to a public registry. Building it yourself and
hosting it in your own registry is the recommended posture, so that the provenance and
patching cadence of the image that reads your source code belong to you. See
[Build and host your own image](../how-to/run-in-a-container.md#own-image) for the reasoning, the
rebuild cadence it commits you to, and offline builds.

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
# Specify a custom container image
export ASH_IMAGE_NAME="my-registry/ash:custom"
ash scan --mode container
```

### Building Custom Images

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
# Build a custom image
ash build-image --build-target ci --custom-containerfile ./my-dockerfile
```

## Advanced Configuration Overrides

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Complex configuration overrides
ash scan --config-overrides 'scanners.semgrep.options.config=p/owasp-top-ten'
ash scan --config-overrides 'global_settings.ignore_paths+=[{"path": "build/", "reason": "Generated files"}]'
```

## Working with Suppressions

### Adding Suppressions via Config Overrides

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Add a suppression rule
ash scan --config-overrides 'global_settings.suppressions+=[{"rule_id": "RULE-123", "path": "src/example.py", "reason": "False positive"}]'

# Add a suppression with line range and expiration
ash scan --config-overrides 'global_settings.suppressions+=[{"rule_id": "RULE-456", "path": "src/*.js", "line_start": 10, "line_end": 15, "reason": "Known issue", "expiration": "2025-12-31"}]'
```

### Inline code suppressions

You can suppress individual findings directly in your source code using
special comments. This is useful when a suppression only applies to a
single line and you want the context to live next to the code.

Two directives are supported:

| Directive | Effect |
|-----------|--------|
| `# ash-ignore: <rule-id> [reason]` | Suppresses the finding on the **same line** as the comment. |
| `# ash-ignore-next-line: <rule-id> [reason]` | Suppresses the finding on the **next line**. |

The directives are case-insensitive. The reason text is optional but
recommended.

<!-- doctest: illustrative reason="a fragment of Python code that names objects defined elsewhere" -->
```python
# Suppress a specific rule on the same line:
password = os.environ[
    "DB_PASS"
]  # ash-ignore: CKV-SEC-001 loaded from env, not hardcoded

# Suppress a specific rule on the next line:
# ash-ignore-next-line: BANDIT-B105 password variable is a placeholder
password = "changeme"
```

```javascript
// Languages that use // comments (JS, TS, Java, C#, Go):
const key = process.env.KEY; // ash-ignore: SEC-KEY env var is safe

// Or suppress the next line:
// ash-ignore-next-line: SEC-KEY env var is safe
const key = process.env.KEY;
```

Both inline and config-file suppressions use `Kind1.inSource` in the SARIF
output. They are distinguishable by their justification prefix: config
suppressions start with `"(ASH)"` while inline suppressions start with
`"(ASH inline)"`.

### Temporarily Ignoring Suppressions

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Run a scan ignoring all suppression rules, ignore_paths included
ash scan --ignore-suppressions

# Useful for verifying if suppressed issues have been fixed
ash scan --ignore-suppressions --output-dir ./verification-scan
```

## Programmatic Usage

ASH v3 can be used programmatically in Python:

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```python
from automated_security_helper.interactions.run_ash_scan import run_ash_scan
from automated_security_helper.core.enums import ExecutionStrategy, RunMode

# Run a scan
results = run_ash_scan(
    source_dir="/path/to/code",
    output_dir="/path/to/output",
    mode=RunMode.local,
    strategy=ExecutionStrategy.PARALLEL,
    scanners=["bandit", "semgrep"],
    config_overrides=["scanners.bandit.enabled=true"],
    # Return the results even when there are actionable findings
    fail_on_findings=False,
)

# Access scan results
stats = results.metadata.summary_stats
print(f"Found {stats.total} findings, {stats.actionable} actionable")
```

`run_ash_scan` takes keyword arguments from its signature only. An unknown one, such
as a misspelled `fail_on_finding`, raises `TypeError` naming it; earlier versions
accepted it and ran the scan without it.

The call returns the aggregated results only when the scan's exit code is 0.
Otherwise it ends the way `ash scan` does, by raising `SystemExit` with that code
(see [Exit codes](../reference/exit-codes.md)): 2 for actionable findings while
`fail_on_findings` is on, which is the default, and 1 for an incomplete scan, for
example a selected scanner whose tool is not installed. That exit 1 is a
`ScanIncompleteExit`, a `SystemExit` subclass whose `incompleteness` attribute names
what was incomplete (the scanners and converters that did not run, and any stale
content databases) and whose `results` attribute holds the results. A run ASH refuses
or gives up (3 for a config that does not validate or files git tracks where the scan
writes, 5 for a scanner selection that names nothing, 1 for an error during the scan)
raises `ScanRefusedExit`, a `SystemExit` subclass whose `message` attribute is the
text `ash scan` prints for it.

### Logging to your own handler

ASH logs through the `ash` logger. A handler your application puts on it stays
there when a scan sets up ASH's logging, and it gets ASH's records as written:
file names and tool output from the scanned repository in them included, such as
a line that starts with `::` or holds `##vso[`, which a CI runner reads as a
command. To have your handler write them as ASH's own console and log file do,
with control characters as escapes and CI command lines broken, give it
`CommandSafeFormatter`:

```python
import logging

from automated_security_helper.utils.log import CommandSafeFormatter

handler = logging.StreamHandler()
handler.setFormatter(CommandSafeFormatter("%(levelname)s %(message)s"))
logging.getLogger("ash").addHandler(handler)
```

## CI/CD Integration

> **Tip**: The examples below use pinned versions (`@v3.8.0`) for reproducibility. The `v3` floating tag is frozen at v3.8.0 and no longer moves to new releases, so pin a release tag in CI/CD.

### GitHub Actions

<!-- doctest: config kind=github-actions runner=none reason="a workflow for the reader's own repository, which installs ASH from GitHub" -->
```yaml
name: ASH Security Scan

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      - name: Install ASH
        run: pip install git+https://github.com/awslabs/automated-security-helper.git@v3.8.0
      - name: Run ASH scan
        # Workflow commands are stopped around the scan, as the reusable scan
        # workflow does: tool output is untrusted, and a `::`-line in it would
        # otherwise be acted on by the runner.
        run: |
          token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
          if [ "${#token}" -ne 32 ]; then
            echo "::error::no random token could be read for stop-commands, so the command did not run"
            exit 1
          fi
          printf '::stop-commands::%s\n' "${token}"
          status=0
          ash scan --mode local --fail-on-findings --fail-on-incomplete-scanners \
            --no-allow-stale-content-db 2>&1 || status=$?
          printf '\n::%s::\n' "${token}"
          exit "${status}"
      - name: Upload scan results
        # Also when ASH exits non-zero on findings: without a status function
        # GitHub skips this step after any failed step.
        if: ${{ !cancelled() }}
        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1
        with:
          name: ash-results
          path: |
            .ash/ash_output/reports
            .ash/ash_output/ash_aggregated_results.json
```

### GitLab CI

<!-- doctest: config kind=gitlab-ci runner=none reason="a pipeline for the reader's own project, which installs ASH from GitHub" -->
```yaml
ash-scan:
  image: python:3.11
  script:
    - pip install git+https://github.com/awslabs/automated-security-helper.git@v3.8.0
    - ash scan --mode local --fail-on-findings --fail-on-incomplete-scanners --no-allow-stale-content-db
  artifacts:
    paths:
      - .ash/ash_output/reports
      - .ash/ash_output/ash_aggregated_results.json
```

Both examples keep `scanners/` and `converted/` out of the artifact: those hold each tool's raw output, which is not masked.

## Performance Optimization

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Run scanners in parallel (default)
ash scan --strategy parallel

# Run scanners sequentially
ash scan --strategy sequential

# Clean up temporary files after scan
ash scan --cleanup
```

## Debugging

<!-- doctest: illustrative reason="runs a full scan that needs the tool of every enabled scanner" -->
```bash
# Enable debug logging
ash scan --debug

# Enable verbose logging
ash scan --verbose

# Disable progress display
ash scan --no-progress
```

### Scanner Validation

ASH v3 includes comprehensive scanner validation that monitors scanner registration, enablement, and execution throughout the scan process. When debugging scanner issues:

- Check logs for validation warnings about missing or disabled scanners
- Use `--debug` to see detailed validation checkpoint information
- Look for specific reasons why scanners might be disabled (dependencies, configuration, etc.)
- Run the integration verification test: `python verify_integration.py` (if available in your installation)

The validation system includes result completeness validation that ensures all originally registered scanners appear in the final scan results, even if they failed or were disabled. This provides complete visibility into scan coverage and helps identify any scanners that may have been silently dropped during the scan process.

For detailed information about the scanner validation system, see [See why a scanner did not run](../contributing/testing.md#see-why-a-scanner-did-not-run) in the testing guide.