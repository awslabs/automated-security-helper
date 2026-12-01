# Dependency-Check (community plugin)

[OWASP Dependency-Check](https://github.com/dependency-check/DependencyCheck) is a software composition analysis tool. It identifies the third-party libraries in a tree from file names, hashes and package manifests (Java and .NET archives and npm files), matches them to CPE identifiers, and reports the known vulnerabilities that apply, mostly from the NVD. ASH leaves the tool's experimental analyzers off, so it reads neither `requirements.txt` nor `go.mod`, and it does not resolve the dependencies a standalone `pom.xml` declares. It also turns off the analyzers that start a program of their own and the MSBuild analyzer, so it does not audit `yarn.lock`, pnpm lock files or `Gemfile.lock`, does not run the assembly analyzer over `.dll` and `.exe` files, and does not read `.csproj` or `.vbproj` files. ASH runs it over the scan target and reads the SARIF report it writes. ASH pins release v13.0.0.

## Enabling it

Dependency-Check is a community plugin that ships with ASH. Its plugin module is loaded only when you list it, so an `ash scan` that does not list it is unchanged: no row in the results, the summary, the reports or the SARIF.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_dependency_check_plugins
```

<!-- doctest: illustrative reason="runs a full scan, which needs every scanner installed" -->
```bash
# For one run
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_dependency_check_plugins
```

Only the operator can load this module. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy ([What a delivered config cannot set](../../../how-to/mcp-server.md#what-a-delivered-config-cannot-set)). The exception is a module that the operator's own list names, or whose package it names: ASH keeps the file's entry for it. Dependency-Check downloads vulnerability data and looks packages up off the host, with your NVD API key when one is set, and [What it sends](#what-it-sends) lists each send. Name the module with `--ash-plugin-modules`, `ASH_PLUGIN_MODULES`, `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_dependency_check_plugins"]'`, or a config file outside every git checkout and the scanned directory, passed with `--config`.

With the module listed, `dependency-check` runs by default, like every other scanner. `scanners.dependency-check.enabled: false` turns it off again, and `--scanners` and `--exclude-scanners` select it as they select any scanner. `--scanners dependency-check` without the module listed is refused, with a message naming the module to add. If the tool or Java is not installed, the scanner is reported `MISSING` and the scan exits 1 (the incomplete-scan gate).

## Requirements and the opt-in gate

Two things must be true for it to run, and ASH checks both before starting the tool.

- **Java.** Dependency-Check is a Java program. With no `java` on `PATH` the scanner is `MISSING`.
- **Network.** The vulnerability database is downloaded from the NVD. The scanner is skipped under `--offline` and not run.

`NVD_API_KEY` is optional. Without it Dependency-Check still works, but the first database download is slow and rate limited, and ASH logs a warning. When the variable is set, ASH writes it to a mode 0600 properties file (`nvd.api.key`) in a directory outside the scanned tree that is removed when the run ends, and passes `dependency-check --propertyfile=<file>`. The key is never on the command line, which ASH logs and the process table shows. The variable is passed through the scanner sandbox by name.

## Installing Dependency-Check

- **Local mode:** `ash dependencies install --tool dependency-check`, with the module listed in `ash_plugin_modules` (or added with `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_dependency_check_plugins"]'`), downloads the v13.0.0 release zip from GitHub, checks it against the SHA-256 digest pinned in ASH, unpacks it into a `.dependency-check` directory beside ASH's bin directory, and writes a `dependency-check` launcher script there. Linux and macOS are supported. On Windows, install the release yourself and put its `dependency-check.bat` on `PATH` under the name ASH runs.
- **Container and Nix modes:** the image and the flake do not supply Dependency-Check or Java. Install them, or have `dependency-check` and `java` on `PATH`.
- Any `dependency-check` already on `PATH` is also used.

## What is scanned

**Links leaving the tree**: dependency-check walks the target with Apache Ant and follows no link, so it never lists a link as a file to analyze. Some of its analyzers open paths they build from a walked file, and no option leaves one out: the npm audit analyzer reads the `package.json` beside a `package-lock.json` or `npm-shrinkwrap.json`, and the npm package analyzer reads `node_modules` and the packages under it, below a directory that holds a `package.json` or an npm lock file. The yarn audit analyzer reads the `package.json` beside a `yarn.lock`, and the pnpm audit analyzer runs `pnpm audit` in the directory of a `pnpm-lock.yaml`. ASH turns both off, and still refuses a `package.json` link beside either lock file, because the source read did not survey the tool's other analyzers for what they open beside a file. So ASH does not run dependency-check on a directory holding a link whose target is outside that directory at one of those paths: dependency-check is then `ERROR`, the error names the link, and it is not started. Remove the link, or exclude dependency-check for that scan. ASH also refuses a directory with an npm lock file that names a path leading outside the directory, because the npm package analyzer joins each name in the `packages` object to the directory holding the lock and reads the `package.json` there. ASH resolves every name the way the operating system will, links included, so a name with no `..` leads out too when a link sits in the middle of its path, or when the directory stays inside and the `package.json` in it is a link that leaves; a name such as `../shared` that stays inside is left alone. For a lock with `lockfileVersion` below 2, the analyzer reads each name in its `dependencies` object as a package under `node_modules`. ASH checks the `dependencies` names of every lock the same way, whatever its `lockfileVersion`, with the names a package lists under its own `dependencies` as packages nested under its own `node_modules`, because the source read did not show whether the analyzer follows those. A name under ASH's own output directory is checked like any other, because the exclusion reaches the tool's walk and not a path an analyzer opens. A lock ASH cannot read or parse, or one over 256 MiB, is refused too and the error names it, because its names cannot be listed. A lock that parses and holds neither object holds no name and is left alone. The names the analyzers look up (`package.json`, `node_modules` and the lock files) are compared without regard to case, since a case-insensitive volume opens `PACKAGE.JSON` for `package.json`. Every other link, such as the interpreter link in a virtual environment, is never reached, so ASH leaves it alone. The check reads no ignore file, and leaves out only the lock files in the directories ASH excludes from the walk (see the `dependency-check --exclude` flag below) and the links there at their own paths, which no analyzer opens. A link elsewhere in the tree that leads into that directory still gives a link in it another path, and ASH checks that path: with `web/node_modules` leading to `.ash/ash_output/nm`, the link `.ash/ash_output/nm/left-pad` is read as `web/node_modules/left-pad`. It does not cover the MSBuild analyzer, which reads `Directory.Build.props` files above a project and the files a project imports by relative path, nor the programs the six analyzers that start one would run: ASH turns all of them off, as the flags below say. It does not cover the analyzers the source read did not survey either. This is read from the source of dependency-check v13.0.0, not measured with a run.

ASH runs `dependency-check` from the source directory with the source target as `.`, so the report names files relative to the source. The tool writes absolute `file://` URIs; ASH rewrites those under the source directory to relative paths and leaves any other as it is.

Flags ASH passes, each flag and its value as one token joined by an equals sign:

- `--format=SARIF` and `dependency-check --out=<directory>`: the report, `dependency-check-report.sarif`.
- `dependency-check --scan=.`: the target. `dependency-check --scan` takes its value and has no `--` form.
- `dependency-check --disableOssIndex`: OSS Index sends package coordinates to a third party and needs an account, so it is off.
- `dependency-check --disableMSBuild`: the MSBuild project analyzer, on by default, looks for `Directory.Build.props` and `Directory.Packages.props` in the directory of each `.csproj` and `.vbproj` file and in every parent directory up to the filesystem root, and follows the relative `<Import>` paths in them. That search reads above the scan root and ASH cannot bound it, so the analyzer is off, and .NET project files (`.csproj` and `.vbproj`) are not analyzed.
- `dependency-check --disableYarnAudit`, `dependency-check --disablePnpmAudit`, `dependency-check --disableBundleAudit`, `dependency-check --disableMixAudit`, `dependency-check --disableGolangMod` and `dependency-check --disableAssembly`: dependency-check starts none of `yarn`, `pnpm`, `bundle-audit`, `mix_audit`, `go` and `dotnet`, the programs those six analyzers run. Each of these six analyzers starts a program of its own, and that program reads its settings and project files from the scanned directory, where ASH cannot bound what they ask of it. What each would have started, and where: ASH runs the tool from the source directory, so the tool's working directory is the source directory.
  - Yarn audit: `yarn --version` in the tool's working directory, then `yarn audit` (`yarn npm audit` from yarn 2) in the directory of each `yarn.lock`.
  - pnpm audit: `pnpm --help` in the tool's working directory, then `pnpm audit` in the directory of each pnpm lock file.
  - Bundler audit: `bundle-audit version` in the tool's temporary directory, then `bundle-audit check` in the directory of each `Gemfile.lock`.
  - Mix audit: `mix_audit --version` in the tool's temporary directory, then `mix_audit` in the directory of each `mix.lock`. The tool leaves it off until `dependency-check --enableExperimental`.
  - Go modules: `go mod edit` in the tool's temporary directory, then `go list -json -m -mod=readonly all` in the directory of each `go.mod`. The tool leaves it off until `dependency-check --enableExperimental`.
  - .NET assemblies: `dotnet --info` (only when no dotnet path is set), then `dotnet` on the tool's GrokAssembly helper, once on its own and then over each `.dll` and `.exe`, all in the tool's working directory.

  ASH passes all six flags, the two experimental ones included, so a change to the tool's defaults cannot turn them on. The yarn audit, pnpm audit and Bundler audit analyzers are the ones that audit `yarn.lock`, pnpm lock files and `Gemfile.lock`, and the assembly analyzer is the one that analyzes `.dll` and `.exe` files, so those audits and that analysis do not run. The npm analyzers stay on, because they start no program: the npm audit request is listed under [What it sends](#what-it-sends).
- `dependency-check --exclude=**/<directory>/**`: ASH's own output directory when it is inside the source tree, so the copies of files ASH converted are not analyzed. Where git lists a file the repository committed under that directory, ASH excludes only its own directories in it that hold no committed file, and the committed file is analyzed like any other.
- `dependency-check --propertyfile=<file>`: only when `NVD_API_KEY` is set.

ASH never passes `dependency-check --failOnCVSS` (ASH rates the findings), `dependency-check --noupdate`, `dependency-check --purge`, `dependency-check --updateonly`, `dependency-check --suppression`, `dependency-check --hints`, `dependency-check --symLink` (the walk would then follow every link), or any flag that names a credential, a database connection or an artifact repository. The other analyzers keep the tool's defaults, so the Maven Central lookups run, and the tool's own `dependency-check --enableExperimental` analyzers do not.

## What it sends

This list is read from the tool's v13.0.0 source. It was not measured: no run was captured on a host with Java.

ASH turns off four of the tool's sends:

- Telemetry. Unless `SCARF_NO_ANALYTICS` or `DO_NOT_TRACK` is `true` in its environment, the tool makes a call to `https://dependency-check.gateway.scarf.sh/scan/`. ASH sets both to `true` in the tool's environment, whatever your environment holds, and passes both through the scanner sandbox by name.
- OSS Index. It is off, as the flags above say.
- The yarn audit request. The yarn audit analyzer asks the package registry about the packages in a `yarn.lock`, and it is off, as the flags above say.
- The pnpm audit request. The pnpm audit analyzer asks the package registry about the packages in a pnpm lock file, and it is off, as the flags above say.

The MSBuild search above the scan root is a read, not a send. It is off too, as the flags above say. So are the other four analyzers that start a program; what their programs would fetch is not counted above.

The other sends stay on. They run whenever the module is loaded, and only the operator can load it:

- Vulnerability data. The tool updates its database, mostly from the NVD, before any analyzer runs, and ASH does not stop it; see [Offline and air-gapped use](#offline-and-air-gapped-use).
- Maven Central. The central analyzer, which ASH leaves on, looks up the libraries the tool finds at Maven Central. What those lookups carry was not read.
- The npm audit request. For a `package-lock.json`, the tool sends a payload built from it and the `package.json` beside it to `https://registry.npmjs.org/-/npm/v1/security/audits`.

## Configuration

The plugin has no options of its own. The shared scanner options apply.

<!-- doctest: config kind=other reason="a scanner section shown in isolation" -->
```yaml
scanners:
  dependency-check:
    enabled: true
    options:
      # Seconds for the whole scan (default 1800; null for no limit). The first
      # run downloads the database, so raise this for a first scan without
      # NVD_API_KEY.
      scan_timeout: 1800
      # Scanner-level severity threshold override.
      severity_threshold: null
```

Nothing in the options can point the tool at a file or hide a finding, so none is operator-only. An MCP client cannot configure Dependency-Check at all: its whole section, `/scanners/dependency-check/**`, is denied to every client, as for each scanner that can send data off the host. What the tool sends is listed under [What it sends](#what-it-sends).

## Severity

Dependency-Check writes every result with SARIF level `warning`, whatever the vulnerability's score. The score is on the rule the result points to: `security-severity` holds the CVSS v3 or v4 base score (v4 wins when both are present), and a rule with only a CVSS v2 entry has `cvssv2_severity`. ASH rates each result from its rule, sets `issue_severity` and sets the SARIF level to agree:

| CVSS score | ASH severity | SARIF level |
|---|---|---|
| 9.0 to 10.0 | CRITICAL | error |
| 7.0 to 8.9 | HIGH | error |
| 4.0 to 6.9 | MEDIUM | warning |
| 0.1 to 3.9 | LOW | note |
| 0.0 | INFO | note |

With no v3 or v4 score, the CVSS v2 word names the rating: HIGH, MEDIUM or LOW. With neither, the result is MEDIUM with level `warning`, which is what the tool wrote. These are vulnerabilities in a dependency, not necessarily reachable from your code, so a CRITICAL result means a critical advisory exists for a library the tree contains.

## Exit status

Without `dependency-check --failOnCVSS` the tool exits 0 when the run finished, whether or not it found anything. Any other exit code fails the scan even when a report is on disk: 14 means an analyzer did not finish, so the report may be partial, and 11 to 13 are database, report and fatal analysis errors. Tool output is never copied into the scan's errors, because it names the files analyzed; the failure message names the scanner's log file instead.

## Suppressions

ASH suppressions by rule, path and line work as for any scanner. The rule id is the vulnerability id, such as `CVE-2021-44228`.

<!-- doctest: config kind=other reason="a suppression entry shown in isolation" -->
```yaml
global_settings:
  suppressions:
    - rule_id: CVE-2021-44228
      path: lib/legacy.jar
      reason: the vulnerable class is removed from this jar
```

Dependency-Check's own suppression files are not read: ASH does not pass `dependency-check --suppression`, so a file in the scanned tree cannot drop findings before ASH sees them. Package-scoped and symbol-scoped suppressions do not apply.

## Offline and air-gapped use

The tool needs its vulnerability database. ASH passes neither `dependency-check --noupdate` nor `dependency-check --data`, so it cannot use a database prepared elsewhere, and under `--offline` the scanner is skipped. A scan that must run without the network needs a change to the plugin that exposes a database directory; none exists today. Online, the database lives where the tool keeps it by default, inside the unpacked release. Under a scanner sandbox that location is read-only: the sandbox gives the directories the `dependency-check` launcher runs from read access only, and the plugin declares no cache path for the sandbox to make writable, so the tool's writes to its database are refused, not discarded, and a sandboxed run cannot update it.

## Limits of this page

The flags, the report shape and the list of sends come from the tool's documentation and source at v13.0.0. They were not measured against a run, because no host with Java was available when the plugin was written.

## License

Dependency-Check is Apache-2.0 licensed and ASH does not modify it. ASH does not redistribute it in the container image; the install step downloads the upstream release.
