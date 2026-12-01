# gosec (community plugin)

[gosec](https://github.com/securego/gosec) inspects Go source for security problems:
hard-coded credentials, unhandled errors, weak cryptography, file and command
injection patterns, unsafe use of `net`, `os` and `unsafe`, and similar. Each issue
carries a gosec rule id (`G101`, `G104`, `G304` and so on), a severity and a CWE.

## Enabling it

gosec is a community plugin that ships with ASH. Its plugin module is loaded only when you list it, so an `ash scan` that does not list it is unchanged: no row in the results, the summary, the reports or the SARIF.

```yaml
# .ash/.ash.yaml
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_gosec_plugins
```

<!-- doctest: illustrative reason="runs a full scan, which needs every scanner installed" -->
```bash
# For one run
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_gosec_plugins
```

With the module listed, `gosec` runs by default, like every other scanner. `scanners.gosec.enabled: false` turns it off again, and `--scanners` and `--exclude-scanners` select it as they select any scanner. `--scanners gosec` without the module listed is refused, with a message naming the module to add. If gosec or the Go toolchain is not installed, the scanner is reported `MISSING` and the scan exits 1 (the incomplete-scan gate).

There is no license or service gate. gosec is Apache-2.0 and runs on the host, and the plugin sends nothing off it.

## Installing gosec

gosec needs the `gosec` binary and the Go toolchain (`go`) on `PATH`. gosec loads packages through `go`, and it fails without it.

- **Local mode:** `ash dependencies install --tool gosec`, with the module listed in `ash_plugin_modules` (or added with `--config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_gosec_plugins"]'`), downloads the pinned gosec v2.30.0 release archive from GitHub and verifies it against the SHA256 digest pinned in ASH. Linux, macOS and Windows on x86_64 and arm64 are supported. It does not install Go.
- **Container mode:** the image includes gosec only when the image build installs it; install the Go toolchain in a derived image, or use local mode.
- Any `gosec` already on `PATH` is also used.

## What is scanned

**Links leaving the tree**: gosec loads packages through the `go` command, which opens a link to a source file (Go, C, assembly and the like, unless its name begins with `_` or `.`), to `go.mod`, `go.sum`, `go.work`, `go.work.sum` or `vendor/modules.txt`, and builds an imported package through a link to a directory. gosec has no option that leaves one path out. So ASH does not run it on a directory holding such a link whose target is outside that directory: gosec is then `ERROR`, the error names the link, and gosec is not started. A link to a directory is refused unless a name in its path below its module root, the directory of the nearest `go.mod`, cannot be part of a Go import path (it holds a space, an `@` or another character outside letters, digits and `-._~+`, or it ends in a dot), because ASH cannot tell which packages are imported. A name above the module root is no part of an import path, so it does not excuse a link below the root. A link leaving the tree in a directory that another link inside the tree leads to is judged under that link's name too, and the error then names both the link and the path the `go` command reaches it by. A `use` line in a `go.work`, and the right side of a `replace` in a `go.mod` when it is a file path (one that starts with `./`, `../` or `/`, or with a drive such as `C:`), name module directories by file path, and the `go` command then reads a link to a directory under any name. So when the tree holds a `go.work`, at any depth and in any case, or a `go.mod` with such a local `replace`, ASH refuses every link to a directory that leaves the tree, whatever its name, and the error says why. The same holds when the tree has no `go.mod` at its root and the nearest `go.mod` above it, the module its packages then belong to, has such a `replace`; the error names that file. A `go.mod` that ASH cannot read in full as text counts as holding one, since ASH refuses rather than guesses. The names the `go` command looks up (`go.mod`, `go.sum`, `go.work`, `go.work.sum` and `vendor/modules.txt`) are compared without regard to case, since a case-insensitive volume opens `GO.MOD` for `go.mod`; a source file's extension is compared as written. Remove or rename the link, or exclude gosec for that scan. A link to any other file, such as the interpreter link in a virtual environment, is not opened by the `go` command, so ASH leaves it alone. Three cases are not covered. A header that a cgo file includes is read by the C compiler under any name. A local `replace`, in a `go.mod` or in a `go.work`, whose path leaves the tree with no link at all (`replace m => ../elsewhere`) makes the `go` command read outside the tree, and no link rule can see it, so ASH does not cover that case. A `use` line in a `go.work` whose path leaves the tree with no link at all (`use ../elsewhere`) makes the `go` command read outside the tree in the same way. ASH reads no `use` line: it looks for a `go.work` by its name, only to refuse the links to directories that leave the tree, so it does not cover that case either. A path in either directive may also be absolute (`use /elsewhere`, `replace m => /elsewhere`); the `go` command reads it the same way, and ASH does not cover it either. The check reads no ignore file. This is read from the source of gosec v2.30.0 and Go, and the `go.work` and `replace` rule from Go's module reference, not measured with a run.

gosec is run from the source directory over `./...`, so it scans the Go packages of the module there. The project needs a `go.mod`. In a run without `--sandbox`, ASH runs the `go` command that gosec starts with `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local` and `GOENV=off`, and with `GOPRIVATE` and `GONOPROXY` set to `none`, a pattern no module path matches. The `go` command reads `$GOROOT/go.env` whatever `GOENV` says, and takes a variable that is unset or empty in its environment from that file. ASH sets both lists, so neither is taken from that file. By default, a `--sandbox` run gets no network and no Go environment variable except the `GOWORK=off` that keeps a `go.work` above the scanned tree out of use, and in an `--offline` run `GOPROXY=off` and `GOTOOLCHAIN=local` as well. Either way a gosec scan downloads nothing, online or offline. A `go.work` in a directory above the scanned tree is not used, with `--sandbox` or without: when the tree has no `go.work` of its own and a directory above it holds one, ASH runs the `go` command with `GOWORK=off`, and an operator's `GOWORK` other than `off` is removed. The module dependencies must already be in the local module cache (run `go mod download` in the module before the scan; a `--sandbox` run does not use that cache, because by default it is passed neither `GOMODCACHE` nor `GOPATH` and does not see your home directory) or in a `vendor/` directory (`go mod vendor`); ASH runs neither. If packages fail to load, gosec exits 1 and reports findings only in the packages that did load. ASH fails the scan with a message that names those two remedies; it is never reported as a clean scan. ASH runs gosec with `-stdout=true` and `-verbose=json`, so beside the SARIF it prints a JSON report whose `Golang errors` map has an entry for each file, package directory or unnamed package that gosec recorded errors for while it loaded or checked packages. The scan fails when that map has an entry other than one ASH leaves out as its own (below), or when ASH cannot read the report, whether or not gosec reported findings. An entry for a file ASH wrote under an output directory inside the scanned tree is left out the way a result in such a file is dropped, and so is an entry for a package directory there that holds no file the repository committed. An entry for a file the repository committed there, or for the package directory that holds one, still counts. ASH writes the whole map, with the errors, to `gosec.golang-errors.json` beside the SARIF report. The report quotes source, so ASH keeps it out of its logs and messages, and the message gives the number of entries and the path of that file without naming the entries. If gosec exits 1 and every result in its report, and every entry in its map, is in a file ASH wrote under an output directory inside the scanned tree, ASH drops those results, leaves out those entries, and fails the scan with a message that names the directories they were in. When one is this run's own output directory, the message says to run with `--output-dir` set to a directory outside the tree. When only an earlier run's directory held them, it says to remove that output or move it out of the tree, since a different `--output-dir` would change nothing. ASH judges which output directory is this run's own by its classification of its output directories, so the host's output directory in a container scan, a workspace's output directory and a link or case spelling of this run's directory all count as this run's, and so does a subdirectory of one of them that ASH created. An entry for any other file or directory takes precedence: the scan then fails with the message about the map, so the advice about the output directory never hides it. A `go` line in `go.mod` that is newer than the installed Go needs that Go installed. In a run without `--sandbox`, `go env -w` settings are not read, so a `GOMODCACHE` or `GOPATH` set only that way has to be set in the environment instead.

Test files (`_test.go`) are skipped unless `include_tests` is on. ASH's ignore files (`.gitignore` and `.ignore`) decide ASH's scan set, not what gosec scans: gosec reads the source directory itself, ASH passes it no exclusion, and ASH applies no ignore file to its findings, so gosec can report a file an ignore file excludes. `global_settings.ignore_paths` apply to the findings after the scan, and results under ASH's own output directory are dropped. A result in a file the repository committed there is kept.

## Configuration

<!-- doctest: config kind=other reason="community plugin options, valid only with the module listed" -->
```yaml
scanners:
  gosec:
    enabled: true
    options:
      include_tests: false   # also scan _test.go files (gosec -tests)
```

ASH runs `gosec -fmt=sarif -out=<report> -nosec=true -stdout=true -verbose=json -- ./...`. `-stdout=true` with `-verbose=json` makes gosec print a JSON copy of its report on its standard output, which ASH reads only for the list of files whose package did not load. `-nosec=true` makes gosec ignore `#nosec` comments, so every finding reaches ASH and suppressions are reported and counted there. gosec's own config file (`-conf`) is never passed.

## Severity

gosec rates each issue LOW, MEDIUM or HIGH. ASH reports the same rating and sets the SARIF level to match:

| gosec severity | ASH severity | SARIF level |
|---|---|---|
| HIGH | HIGH | error |
| MEDIUM | MEDIUM | warning |
| LOW | LOW | note |

gosec writes the SARIF level `error` for both MEDIUM and HIGH and `warning` for LOW, and puts the severity word on the rule's tags. ASH reads that tag to separate MEDIUM from HIGH. Where gosec's `error` cannot be resolved (the rule's tag says LOW), ASH rates the result HIGH, the more severe reading. gosec's confidence does not change the severity. The rating is HIGH and not CRITICAL because these are static-analysis findings whose impact depends on context.

## Suppressions

Suppress a finding with an ASH suppression by rule id, path and line:

<!-- doctest: config kind=other reason="community plugin suppression example" -->
```yaml
global_settings:
  suppressions:
    - rule_id: G304
      path: pkg/util.go
      line_start: 20
      line_end: 20
      reason: The path comes from a trusted, validated configuration value.
```

`#nosec` comments in the code do not hide findings from ASH, because the scan runs with `-nosec=true`. Package-scoped and symbol-scoped suppressions do not apply.

## Offline and air-gapped use

gosec itself needs no network. In a run without `--sandbox`, ASH runs the `go` command with `GOPROXY=off` and `GOTOOLCHAIN=local`. By default, a `--sandbox` run gets no network and no Go environment variable except the `GOWORK=off` that keeps a `go.work` above the scanned tree out of use, and in an `--offline` run `GOPROXY=off` and `GOTOOLCHAIN=local` as well. Either way nothing is fetched, online or offline. Go module resolution then reads only what is already on the host: with a cold module cache and no `vendor/` directory the packages do not load and the scan fails. Populate the module cache (`go mod download`; a `--sandbox` run does not use that cache, because by default it is passed neither `GOMODCACHE` nor `GOPATH` and does not see your home directory) or a `vendor/` directory (`go mod vendor`) before the scan, online or offline.

## License

gosec is Apache-2.0. See [third-party licenses](../../../how-to/run-in-a-container.md#third-party-licenses).
