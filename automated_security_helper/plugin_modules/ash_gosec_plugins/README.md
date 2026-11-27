# gosec scanner plugin

Go source security analysis for ASH, using [gosec](https://github.com/securego/gosec)
(Apache-2.0). A scan that does not list this module is unchanged.

## Enabling

```yaml
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_gosec_plugins
```

Listing the module is the opt-in. There is no license or service gate: gosec runs
locally and sends nothing off the host.

## Installing

gosec needs two things on `PATH`: the `gosec` binary and the Go toolchain (`go`),
because gosec loads packages through it.

```bash
ash dependencies install \
  --config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_gosec_plugins"]' \
  --tool gosec
```

This installs the pinned gosec release. It does not install Go. gosec also needs the
project's module dependencies in the local module cache (or a `vendor/` directory);
ASH does not run `go mod download`, and a scan whose packages fail to load fails
instead of passing as clean.

## Configuration

```yaml
scanners:
  gosec:
    enabled: true
    options:
      include_tests: false   # scan _test.go files too (gosec -tests)
```

## What it runs

`gosec -fmt=sarif -out=<report> -nosec=true -- ./...` from the source directory.
`-nosec=true` makes gosec ignore `#nosec` comments so every finding reaches ASH, where
suppressions are reported and counted.

## Links leaving the tree

gosec loads packages through the `go` command, which opens a link to a source file
(unless its name begins with `_` or `.`), to `go.mod`, `go.sum`, `go.work`,
`go.work.sum` or `vendor/modules.txt`, and builds an imported package through a link to a
directory. gosec has no option that leaves one path out. ASH does not run it on a
directory holding such a link leaving it, and the error names the link. A link to a
directory is refused unless a name in its path below its module root (the directory of
the nearest `go.mod`) cannot be part of an import path, since ASH cannot tell which
packages are imported. A link leaving the tree in a directory that another link inside
the tree leads to is judged under that link's name too, and the error then names the
path the `go` command reaches it by. The names the `go` command looks up (`go.mod`,
`go.sum`, `go.work`, `go.work.sum` and `vendor/modules.txt`) are compared without
regard to case, since a case-insensitive volume opens `GO.MOD` for `go.mod`. A link to
any other file is not opened by
the `go` command, so ASH leaves it alone (a header that a cgo file includes is read by
the C compiler under any name, which ASH does not cover).

## Severity

LOW is LOW (SARIF `note`), MEDIUM is MEDIUM (`warning`), HIGH is HIGH (`error`). gosec
itself writes `error` for both MEDIUM and HIGH; ASH reads the rule's severity tag to tell
them apart and, where that is not enough, rates the result HIGH.

## Documentation

https://awslabs.github.io/automated-security-helper/docs/plugins/community/gosec-plugin/
