# ASH Snyk Code Plugin

This plugin integrates [Snyk Code](https://snyk.io/product/snyk-code/) CLI tool with the Automated Security Helper (ASH) to provide comprehensive static application security testing (SAST) for source code vulnerabilities.

## Overview

The Snyk Code plugin enables ASH to leverage Snyk's powerful static analysis capabilities for:

- **Static Application Security Testing (SAST)**: Identifies security vulnerabilities in source code
- **Real-time Analysis**: Fast scanning with minimal false positives
- **Multi-language Support**: Supports JavaScript, TypeScript, Python, Java, C#, PHP, Go, Ruby, Scala, Swift, and mor. See a full list [here](https://docs.snyk.io/supported-languages-package-managers-and-frameworks#supported-languages)
- **Developer-friendly Results**: Provides actionable remediation guidance with code examples

## Prerequisites

### Install Snyk CLI

The plugin requires Snyk CLI to be installed and available in your system PATH.

**npm (Recommended)**:
<!-- doctest: illustrative reason="installs the Snyk CLI over the network" -->
```bash
npm install -g snyk
```

**Homebrew (macOS)**:
<!-- doctest: illustrative reason="installs the Snyk CLI over the network" -->
```bash
brew install snyk/tap/snyk
```

**Manual Installation**:
<!-- doctest: illustrative reason="installs the Snyk CLI over the network" -->
```bash
# Download and install latest release
curl -Lo snyk https://github.com/snyk/cli/releases/latest/download/snyk-linux
chmod +x snyk
sudo mv snyk /usr/local/bin/
```

**Other platforms**: See [Snyk CLI Installation Guide](https://docs.snyk.io/cli-ide-and-ci-cd-integrations/snyk-cli/getting-started-with-the-snyk-cli)

### Authentication

Snyk Code requires authentication to access the scanning service:

**Option 1: Environment Variable**
<!-- doctest: illustrative reason="sets a placeholder token for the Snyk CLI" -->
```bash
export SNYK_TOKEN=your-snyk-token
```

**Option 2: CLI Authentication**
<!-- doctest: illustrative reason="needs the Snyk CLI and a Snyk account" -->
```bash
snyk auth
```

**Option 3: Configuration File**
The plugin will automatically check for credentials at `~/.config/configstore/snyk.json`

### Verify Installation

<!-- doctest: illustrative reason="needs the Snyk CLI and a Snyk account" -->
```bash
snyk --version
snyk code test --help
```

## Quick Start

### Basic Configuration

The Snyk Code plugin is not loaded by default. Its scanner sends the scanned source
to Snyk with your Snyk token, so only the operator running ASH can load it. A config
file inside the scanned tree or any git checkout, such as the repository's own
`.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or
a module inside it, is dropped with a warning, and the scan reports itself
incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A
config an MCP client delivers with such an entry is refused whole under the server's
default policy
([What a delivered config cannot set](../../../how-to/mcp-server.md#what-a-delivered-config-cannot-set)).
The exception is a module that the operator's own list names, or whose package it
names: ASH keeps the file's entry for it.

Load it with `--ash-plugin-modules`:

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
uv run ash --ash-plugin-modules automated_security_helper.plugin_modules.ash_snyk_plugins
```

or with the `ASH_PLUGIN_MODULES` environment variable, which the commands on the
rest of this page assume is set:

<!-- doctest: illustrative reason="a shell outline that needs the Snyk CLI" -->
```bash
export ASH_PLUGIN_MODULES=automated_security_helper.plugin_modules.ash_snyk_plugins
```

A repository's own config cannot load the package, or select the scanner through
another installed package that lists or imports it: the scanner is selected only
when `--ash-plugin-modules`, `ASH_PLUGIN_MODULES`,
`--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_snyk_plugins"]'`
or a config file outside every git checkout and the scanned directory, passed with
`--config`, loads this package or the package that lists it.

A config file outside every git checkout and the scanned directory, passed with
`--config`, can list it too:

```yaml
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_snyk_plugins
```

The scanner's settings, except `honor_tree_exclusions` (see
[Exclusion files in the scanned tree](#exclusion-files-in-the-scanned-tree)),
can stay in the repository's `.ash.yaml`:

```yaml
scanners:
  snyk-code:
    enabled: true
    options:
      severity_threshold: "MEDIUM"
```

### Run Snyk Code Scan

snyk-code does not scan a source directory that holds ASH's output directory (see
[ASH's output directory](#performance-considerations)), so these commands write ASH's
output outside the scanned tree with `--output-dir`. With the default
`.ash/ash_output`, snyk-code reports `ERROR` for the source and names the output
directory.

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
# Scan current directory
uv run ash --scanners snyk-code --output-dir ../ash_output

# Scan specific directory
uv run ash --scanners snyk-code --output-dir /path/to/ash_output --source-dir /path/to/project
```

### Run Snyk Code Scan without an ASH configuration file

If you want to run Snyk code scan without saving a configuration file for ASH, use the following
command to enable the plugin

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
# Scan current directory only with snyk-code
uv run ash --scanners snyk-code --output-dir ../ash_output --config-overrides "ash_plugin_modules+=[\"automated_security_helper.plugin_modules.ash_snyk_plugins\"]"

# SCan current directory with all available scanners (including snyk-code)
uv run ash --output-dir ../ash_output --config-overrides "ash_plugin_modules+=[\"automated_security_helper.plugin_modules.ash_snyk_plugins\"]"

```

## Configuration Options

### Severity Filtering

Configure the minimum severity level for reported vulnerabilities:

```yaml
scanners:
  snyk-code:
    enabled: true
    options:
      severity_threshold: "HIGH"  # Options: LOW, MEDIUM, HIGH, CRITICAL
```

### Exclusion files in the scanned tree

`snyk code test` reads exclusions from files in the directory it tests, at any
depth, and leaves the files they name out of its analysis: the `exclude.code` and
`exclude.global` entries of a `.snyk` file, and the rules of a `.dcignore` file.
Its legacy implementation also reads any file whose name ends in `.snyk`,
`.dcignore` or `.gitignore`. It has no option that turns this off, and
`snyk code test` takes no `snyk test --policy-path`. So when such a file reaches
what snyk is given, snyk-code does not run, and its error names the files. For the
source directory snyk is given a copy of the scan set, so a file in the tree but
outside the scan set does not stop the run. A file under `.git`, or in a directory
a `.gitignore` excludes, is outside the scan set. For converted files it is given
ASH's directory of converted files. A `.snyk` file with only
open source `ignore` entries or other `exclude` sections does not count, and
neither does `.gitignore`, which ASH's own scan set honors too.

To accept a repository's exclusions, set `honor_tree_exclusions` with
`--config-overrides`:

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
uv run ash --scanners snyk-code --config-overrides 'scanners.snyk-code.options.honor_tree_exclusions=true'
```

or in a config file outside every git checkout and the scanned directory, passed with
`--config`:

```yaml
scanners:
  snyk-code:
    enabled: true
    options:
      honor_tree_exclusions: true
```

A config file inside the scanned tree, such as the repository's own
`.ash.yaml`, or one an MCP client delivered, does not set it.

### Advanced Options

```yaml
scanners:
  snyk-code:
    enabled: true
    options:
      severity_threshold: "MEDIUM"
      # Additional scanner-specific options can be added here
```

## Usage Examples

### High Severity Issues Only

```yaml
scanners:
  snyk-code:
    enabled: true
    options:
      severity_threshold: "HIGH"
```

### All Severity Levels

```yaml
scanners:
  snyk-code:
    enabled: true
    options:
      severity_threshold: "LOW"
```

### Combined with Other Scanners

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
# Use Snyk Code alongside other ASH scanners
uv run ash --scanners snyk-code,bandit,semgrep --output-dir ../ash_output
```

### CI/CD Integration

<!-- doctest: illustrative reason="needs a container runtime" -->
```bash
# Run in container mode for CI/CD
uv run ash --mode container --scanners snyk-code --output-dir ../ash_output --ash-plugin-modules automated_security_helper.plugin_modules.ash_snyk_plugins
```

## Output Integration

Snyk Code results are integrated into ASH's unified reporting system:

- **SARIF Format**: Machine-readable results for CI/CD integration
- **HTML Reports**: Visual security dashboard with remediation guidance
- **JSON/CSV**: Structured data for analysis and tracking
- **Markdown**: Human-readable summaries for pull requests

`snyk code test` exits 0 when it finds nothing and 1 when it finds something. ASH treats both as a completed scan and reports the findings from the SARIF file Snyk writes, each at the level Snyk gave it (`error` as CRITICAL, `warning` as MEDIUM, `note` as LOW) and a finding Snyk marks ignored as suppressed. Whether the scan then fails is decided by ASH's severity threshold, as for every scanner. A run that exits 1 but whose SARIF file holds no results, and any other exit code except 3, such as 2 (a failed run), is reported as a snyk-code scanner error. Exit code 3, no supported files found, evaluated nothing and is reported SKIPPED (see [Troubleshooting](#troubleshooting)).

## What ASH sends to Snyk

`snyk code test` uploads the files of the directory it tests, and it has no option that leaves a path out. For the source directory, once it holds none of what snyk-code refuses to run on (a link leaving it, ASH's output directory, a file an ignore path matches, or a file of an earlier run's output; see [Performance Considerations](#performance-considerations)), ASH therefore runs it on a copy of the scan set. The copy is made in a new directory under the system temporary directory (`TMPDIR`), outside both the scanned directory and the output directory, and is removed when the scan of that directory ends; snyk-code reports an error rather than run when `TMPDIR` is inside either of them. A run that is killed (with SIGKILL, or SIGTERM) leaves its copy behind. On Linux and macOS, each later snyk-code run removes such copies: the user's own `ash-snyk-code-*` directories that no running scan holds and that were last modified longer ago than the scan timeout (`scanners.snyk-code.options.scan_timeout`, 1800 seconds by default, or an hour when it is null). On Windows, remove them yourself. Under the scanner sandbox, the Snyk CLI is given read access to that directory for its run. The copy leaves out:

- files under `global_settings.ignore_paths`, matched the way ASH matches findings against ignore paths;
- files that a `.gitignore` or `.ignore` file excludes from the scan set, and this run's output directory and an earlier run's `.ash/ash_output` that git can speak for, apart from the files git tracks there (an earlier run's `.ash/ash_output` that git cannot speak for is not left out: the run is refused instead, see [Performance Considerations](#performance-considerations));
- symlinks, files with more than one hard link, paths outside the scanned directory, and files ASH cannot read, which ASH counts in a warning.

If ASH cannot write the copy, because the disk is full for example, snyk-code reports a scanner error instead of testing part of the tree. It reports one too when it leaves out every file it would have sent, so a tree of links is not reported as a clean scan. When the scan set holds no file to send, nothing is sent, snyk-code does not run, and the log says so. Files the converters wrote are tested where ASH wrote them. Making the copy takes time and disk space in proportion to the scan set. As for every scanner, a finding in a file under an ignore path is also left out of the reports.

Ignores managed in the Snyk app belong to a Snyk project, and Snyk may rely on the tested directory's git remote to find that project. The copy ASH sends carries no `.git` directory, so Snyk may not match it to that project, and those ignores may not apply: a finding ignored in the Snyk app can be reported again. To keep a finding out of ASH's results, suppress it in ASH's configuration.

## Performance Considerations

- **First Run**: May require initial authentication and setup
- **Network Dependency**: Requires internet connection for cloud-based analysis
- **Large Codebases**: Scanning time scales with codebase size
- **Rate Limits**: Snyk may apply rate limits based on your subscription tier
- **Offline Mode**: Snyk Code needs Snyk's service, so offline it does not run and is reported MISSING (see [Offline Mode](#offline-mode))
- **Links leaving the tree**: `snyk code test` uploads the files it reads and has no option that leaves out one path, so ASH does not run it on a directory holding a link, to a file or to a directory, whose target is outside that directory. snyk-code is then `ERROR`, and the error names the link. Remove the link, or exclude snyk-code for that scan. The check reads no ignore file, so a link in a directory a `.gitignore` excludes, such as the interpreter link in a virtual environment, counts.
- **ASH's output directory**: by default it is inside the scanned tree (`.ash/ash_output`), and it holds an earlier run's reports and logs and the converted files, which `snyk code test` would upload with the source. So snyk-code refuses a source directory that holds ASH's output directory: it is `ERROR`, `snyk code test` is not started, and the error names the output directory. To run snyk-code on the source, pass `--output-dir` with a directory outside the scanned tree. The `.gitignore` ASH writes in an output directory inside the tree is not relied on for this, since that snyk honors it is read from snyk's sources, not measured. The converted files are still scanned, as their own target.
- **An earlier run's output**: ASH leaves an earlier run's `.ash/ash_output` out of the scan set only when git lists the repository above it, and then keeps the files git tracks there. Outside a git checkout, say, ASH scans the directory, with a warning, so `snyk code test` would upload its reports and logs with the source. snyk-code therefore refuses a run whose copy would try to send a file under such a directory. It refuses one too when git does name the directory but does not list a file to send under it as tracked there: a scan set built while git did not answer holds an earlier run's untracked files, and git has answered by the time the copy is staged. It is `ERROR`, `snyk code test` is not started, and the error names the directory and the number of files. Remove the directory, or list it in `.gitignore` or `.ignore` with `honor_ignore_files` on. The count is of the files the copy would try to send: a `.gitignore` the copy leaves out because the ignore files are not honored is not one. Only `.ash/ash_output` under the scanned directory and under the working directory is recognized as an earlier run's output; a directory with another name is sent like any other.
- **Ignored paths**: for the same reason, snyk-code refuses a directory holding a file that `global_settings.ignore_paths` matches, since the file would be uploaded. The files are every file snyk would be given: the source directory for the source, and ASH's directory of converted files, wherever it is, for the converted files. Each is matched as ASH matches the location snyk reports for a finding in it, its path below the directory snyk tests, so snyk-code refuses a file exactly when ASH would drop its findings. A converted file is matched by its path below the directory of converted files, such as `archive/src__bundle__zip/vendor/m.js`; an ignore path naming a source archive or notebook exactly keeps it from being converted at all. `snyk code test` is then not started, snyk-code is `ERROR`, and the error names the first such file and the pattern that matched it, and gives the number of files and the patterns. Narrow `ignore_paths`, or exclude snyk-code with `--exclude-scanners snyk-code`. The check reads no ignore file either, so an ignore path that matches only files a `.gitignore` excludes still refuses. ASH's own default exclusions for bandit and checkov, such as `node_modules/`, are not ignore paths: they do not drop findings, and do not stop snyk-code. snyk-code has no exclusion option of its own. This applies to the operator's ignore paths: the ignore paths in a config an MCP client delivered drop their findings but do not stop the upload, so a client that does not want its files sent leaves snyk-code out with the `excluded_scanners` argument of `run_ash_workspace_scan`. `run_ash_scan` has no argument that selects scanners, so a client using it does not deliver the files it does not want sent.

## Troubleshooting

### Common Issues

**Snyk CLI not found**:
<!-- doctest: illustrative reason="installs the Snyk CLI over the network" -->
```bash
# Check if Snyk is in PATH
which snyk

# Install if missing
npm install -g snyk
```

**Authentication errors**:
<!-- doctest: illustrative reason="needs the Snyk CLI and a Snyk account" -->
```bash
# Check authentication status
snyk auth

# Set token via environment variable
export SNYK_TOKEN=your-token-here
```

**Network connectivity issues**:
<!-- doctest: illustrative reason="needs the Snyk CLI and a Snyk account" -->
```bash
# Test connectivity to Snyk services
snyk test --dry-run
```

**Empty directory warnings**:
The plugin will skip scanning if the target directory is empty or doesn't exist, logging an appropriate warning message.

**No supported files (exit code 3)**:
`snyk code test` exits 3 when the target holds no file Snyk Code supports, for example
a tree of only Terraform or YAML. snyk-code then evaluated nothing and is reported
SKIPPED, not ERROR, so it does not fail the completeness gate. Exit code 2 is a Snyk
failure and is reported ERROR.

### Debug Mode

Enable verbose logging to troubleshoot issues:

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
uv run ash --scanners snyk-code --output-dir ../ash_output --log-level DEBUG
```

### Offline Mode

Snyk Code analyzes code on Snyk's service, so it cannot run offline. In offline mode
snyk-code does not run and is reported MISSING, which fails the scan under the default
completeness gate (`fail_on_incomplete_scanners`, exit code 1). To scan offline
without it, leave it out. Both commands assume the plugin is enabled in your
configuration, as shown above:

<!-- doctest: illustrative reason="runs a scan that needs the Snyk CLI and a Snyk account" -->
```bash
# snyk-code is MISSING here, and the scan exits 1
uv run ash --offline --scanners snyk-code

# An offline scan that does not ask for snyk-code
uv run ash --offline --exclude-scanners snyk-code
```

## Integration Examples

### Pre-commit Hook

<!-- doctest: config kind=pre-commit -->
```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: ash-snyk-code
        name: ASH Snyk Code Security Scan
        entry: uv run ash --scanners snyk-code --mode precommit --output-dir ../ash_output --ash-plugin-modules automated_security_helper.plugin_modules.ash_snyk_plugins
        language: system
        pass_filenames: false
```

### GitHub Actions

<!-- doctest: config kind=github-actions runner=none reason="a workflow for the reader's own repository, which needs a Snyk token" -->
```yaml
# .github/workflows/security.yml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Snyk CLI
        run: npm install -g snyk
      - name: Run ASH with Snyk Code
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
          ASH_PLUGIN_MODULES: automated_security_helper.plugin_modules.ash_snyk_plugins
        # ASH's output outside the checkout, so snyk-code scans the source.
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
          uv run ash --scanners snyk-code --output-format sarif --output-dir "${{ runner.temp }}/ash_output" 2>&1 || status=$?
          printf '\n::%s::\n' "${token}"
          exit "${status}"
      - name: Upload SARIF results
        # Also when ASH exits non-zero on findings: without a status function
        # GitHub skips this step after any failed step.
        if: ${{ !cancelled() }}
        uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: ${{ runner.temp }}/ash_output/reports/ash.sarif
```

### GitLab CI

<!-- doctest: config kind=gitlab-ci runner=none reason="a pipeline for the reader's own project, which needs a Snyk token" -->
```yaml
# .gitlab-ci.yml
snyk-security-scan:
  stage: test
  image: node:18
  before_script:
    - npm install -g snyk
  script:
    # ASH's output outside the checkout, so snyk-code scans the source; the
    # report is copied back in afterwards, since artifacts come from the checkout.
    - uv run ash --scanners snyk-code --output-dir /tmp/ash_output
  after_script:
    - cp /tmp/ash_output/reports/ash.sarif ash.sarif
  variables:
    SNYK_TOKEN: $SNYK_TOKEN
    ASH_PLUGIN_MODULES: automated_security_helper.plugin_modules.ash_snyk_plugins
  artifacts:
    when: always
    paths:
      - ash.sarif
```

## Supported Languages

Snyk Code supports static analysis for:

- **JavaScript/TypeScript**: Node.js, React, Angular, Vue.js
- **Python**: Django, Flask, FastAPI
- **Java**: Spring, Maven, Gradle projects
- **C#/.NET**: .NET Framework, .NET Core
- **PHP**: Laravel, Symfony, WordPress
- **Go**: Standard library and popular frameworks
- **Ruby**: Rails, Sinatra
- **Scala**: Play Framework, Akka
- **Swift**: iOS/macOS applications

Full list of supported languages is available at the [Snyk Website](https://docs.snyk.io/supported-languages-package-managers-and-frameworks#supported-languages)

## Documentation

For comprehensive documentation and advanced configuration options, see:
- [ASH Alpha Plugins Documentation](index.md)
- [Snyk CLI Documentation](https://docs.snyk.io/cli-ide-and-ci-cd-integrations/snyk-cli)
- [Snyk Code Documentation](https://docs.snyk.io/products/snyk-code)

## Support

- **ASH Issues**: [GitHub Issues](https://github.com/awslabs/automated-security-helper/issues)
- **Snyk Issues**: [Snyk Support](https://support.snyk.io/)
- **Community**: [ASH Discussions](https://github.com/awslabs/automated-security-helper/discussions)