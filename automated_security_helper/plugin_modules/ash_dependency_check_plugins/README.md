# ASH Dependency-Check Plugin

[OWASP Dependency-Check](https://github.com/dependency-check/DependencyCheck) identifies third-party libraries in a tree (Java and .NET archives and npm files) and reports the known vulnerabilities, mostly from the NVD, that match them. ASH leaves the tool's experimental analyzers off, so it reads neither `requirements.txt` nor `go.mod`, and it does not resolve the dependencies a standalone `pom.xml` declares. It also turns off the analyzers that start a program of their own and the MSBuild analyzer, so it does not audit `yarn.lock`, pnpm lock files or `Gemfile.lock`, does not run the assembly analyzer over `.dll` and `.exe` files, and does not read `.csproj` or `.vbproj` files. ASH runs it over the scan target and reads the SARIF report it writes.

## Enabling

This plugin ships with ASH and is loaded only when its module is listed. An `ash scan` that does not list it is unchanged.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_dependency_check_plugins
```

or, for one run:

<!-- doctest: illustrative reason="runs a full ash scan of the current directory" -->
```bash
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_dependency_check_plugins
```

Only the operator can load this module. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy. Dependency-Check downloads vulnerability data, looks packages up at Maven Central, and sends a payload built from `package-lock.json` and `package.json` to the npm audit service. ASH turns off its telemetry call and OSS Index. It also turns off the six analyzers that start a program (`yarn`, `pnpm`, `bundle-audit`, `mix_audit`, `go` or `dotnet`); the plugin page lists each send and each analyzer that is off.

With the module listed, `dependency-check` runs by default. `scanners.dependency-check.enabled: false` turns it off again.

## Requirements

- A Java runtime on `PATH`. Without one the scanner is reported `MISSING`.
- Network access. The tool downloads its vulnerability database from the NVD on the first run, which is slow without an API key. Set `NVD_API_KEY` to use one; ASH writes it to a private properties file and never puts it on the command line. Under `--offline` the scanner is skipped.

## Installing the tool

<!-- doctest: illustrative reason="downloads and installs the scanner's tool" -->
```bash
ash dependencies install --config-overrides "ash_plugin_modules+=[automated_security_helper.plugin_modules.ash_dependency_check_plugins]" --tool dependency-check
```

This downloads the pinned v13.0.0 release zip, verifies its SHA-256 digest, unpacks it beside ASH's bin directory and writes a `dependency-check` launcher there. Linux and macOS only; a `dependency-check` already on `PATH` is also used.

## Configuration

```yaml
scanners:
  dependency-check:
    enabled: true
    options:
      # Seconds for the whole scan (default 1800; null for no limit). The first run
      # downloads the database, so raise this for a first scan without an API key.
      scan_timeout: 1800
      # Scanner-level severity threshold override.
      severity_threshold: null
```

## Links leaving the tree

dependency-check walks the target with Apache Ant and follows no link, but some of its analyzers open paths they build from a walked file, and no option leaves one out: the `package.json` beside a lock file, and `node_modules` with the packages under it. ASH does not run it on a directory holding a link leaving it at one of those paths, and the error names the link. The lock files include `yarn.lock` and `pnpm-lock.yaml`, although ASH turns off the analyzers that read them, because the source was not read for what the tool's other analyzers open beside a file. ASH also refuses a directory with an npm lock file that names a path leading outside the directory, in its `packages` object or its `dependencies` object, whatever the lock's version, or whose `package.json` at such a path is a link out. The names in `dependencies` are read as packages under `node_modules`, and the names a package lists under its own `dependencies` as packages nested under its own `node_modules`. Every name is resolved with the links on the way, not only a name with `..` in it, and that includes a name under ASH's own output directory. A lock ASH cannot read or parse is refused too, by name, since its names cannot be listed. The names the analyzers look up (`package.json`, `node_modules` and the lock files) are compared without regard to case, since a case-insensitive volume opens `PACKAGE.JSON` for `package.json`. Every other link is never reached, so ASH leaves it alone.

## Severity

Dependency-Check writes every result as `warning`. ASH rates each result from its rule's CVSS score: 9.0 and up is CRITICAL, 7.0 and up HIGH, 4.0 and up MEDIUM, above 0 LOW, 0 INFO. A rule with only a CVSS v2 severity uses that word, and a rule with neither is MEDIUM. The SARIF level is set to match.

## Documentation

Flags (including `dependency-check --disableMSBuild`, which leaves .NET project files unanalyzed, and the six that stop dependency-check starting `yarn`, `pnpm`, `bundle-audit`, `mix_audit`, `go` and `dotnet`), what the tool sends, severity, exit status, offline use and suppressions: [the Dependency-Check plugin page](https://awslabs.github.io/automated-security-helper/docs/plugins/community/dependency_check-plugin/).
