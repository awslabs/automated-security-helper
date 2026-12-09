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

This installs the pinned gosec release. It does not install Go. In a run without
`--sandbox`, ASH runs the `go` command that gosec starts with `GOPROXY=off`,
`GOSUMDB=off`, `GOTOOLCHAIN=local` and `GOENV=off`, and with `GOPRIVATE` and
`GONOPROXY` set to `none`, a pattern no module path matches. The `go` command reads
`$GOROOT/go.env` whatever `GOENV` says, and takes a variable that is unset or empty in
its environment from that file. ASH sets both lists, so neither is taken from that
file. By default, a `--sandbox` run gets no network and no Go environment variable
except the `GOWORK=off` that keeps a `go.work` above the scanned tree out of use, and
in an `--offline` run `GOPROXY=off` and `GOTOOLCHAIN=local` as well. Either way a scan
downloads nothing, online or offline. gosec needs the project's module dependencies
in the local module
cache already (run `go mod download` in the module before the scan; a `--sandbox`
run does not use that cache, because by default it is passed neither `GOMODCACHE`
nor `GOPATH` and does not see your home directory) or in a `vendor/`
directory (`go mod vendor`); ASH runs neither. A scan in which any package fails to
load fails, with a message that names both, instead of passing as clean, even when
gosec reports findings in the packages that did load. A package that fails to load in
a file ASH itself wrote under an output directory inside the scanned tree does not
fail the scan, and gosec's map of the errors it recorded is written to
`gosec.golang-errors.json` beside the report, which the message names. A `go` line
newer than the installed Go needs that Go installed. In a run without `--sandbox`,
`go env -w` settings are not read, so a `GOMODCACHE` or `GOPATH` set only that way has
to be set in the environment instead. A `go.work` in a directory above the scanned
tree is not used, with `--sandbox` or without: when the tree has no `go.work` of its
own and a directory above it holds one, ASH runs the `go` command with `GOWORK=off`.

## Configuration

```yaml
scanners:
  gosec:
    enabled: true
    options:
      include_tests: false   # scan _test.go files too (gosec -tests)
```

## What it runs

`gosec -fmt=sarif -out=<report> -nosec=true -stdout=true -verbose=json -- ./...` from
the source directory. `-nosec=true` makes gosec ignore `#nosec` comments so every
finding reaches ASH, where suppressions are reported and counted. `-stdout=true` with
`-verbose=json` makes gosec print a JSON copy of its report on its standard output,
which ASH reads only for the list of files whose package did not load.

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
path the `go` command reaches it by. A `go.work` anywhere in the tree, or a `go.mod`
with a local `replace` (a right side that is a file path, such as `./x`), names module
directories by file path, so ASH then refuses every link to a directory that leaves the
tree, whatever its name. The names the `go` command looks up (`go.mod`,
`go.sum`, `go.work`, `go.work.sum` and `vendor/modules.txt`) are compared without
regard to case, since a case-insensitive volume opens `GO.MOD` for `go.mod`. A link to
any other file is not opened by the `go` command, so ASH leaves it alone (a header
that a cgo file includes is read by the C compiler under any name, which ASH does not
cover, and neither does it cover a path that leaves the tree with no link at all,
relative or absolute, in a `use` line or a `replace` of a `go.work` or in a local
`replace` of a `go.mod`, such as `use ../elsewhere` or `replace m => ../elsewhere`:
the `go` command reads module files outside the tree, and no link rule can see it).

## Severity

LOW is LOW (SARIF `note`), MEDIUM is MEDIUM (`warning`), HIGH is HIGH (`error`). gosec
itself writes `error` for both MEDIUM and HIGH; ASH reads the rule's severity tag to tell
them apart and, where that is not enough, rates the result HIGH.

## Documentation

https://awslabs.github.io/automated-security-helper/docs/plugins/community/gosec-plugin/
