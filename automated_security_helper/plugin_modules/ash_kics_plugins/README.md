# ASH KICS Plugin

[KICS](https://github.com/Checkmarx/kics) (Keeping Infrastructure as Code Secure) finds misconfigurations in infrastructure-as-code. ASH runs it as `kics scan` over the scan target: Terraform, CloudFormation, Kubernetes, Ansible, OpenAPI, Pulumi, Azure Resource Manager, Google Deployment Manager, Dockerfile, Docker Compose and the other platforms KICS reads. You install KICS: ASH does not provision it yet. ASH was written against KICS v2.1.20.

## Enabling

This plugin ships with ASH and is loaded only when its module is listed. An `ash scan` that does not list it is unchanged.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_kics_plugins
```

or, for one run:

<!-- doctest: illustrative reason="runs a full ash scan of the current directory" -->
```bash
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_kics_plugins
```

Only the operator can load this module. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy. KICS makes three requests of its own, which ASH turns off, and the refusal stays as a second layer.

With the module listed, `kics` runs by default. `scanners.kics.enabled: false` turns it off again. It runs beside the builtin IaC scanners, so a misconfiguration more than one of them finds is reported by each.

## Installing the tool

The KICS release archive holds the `kics` binary only. The queries and libraries come from the same release's assets, which ASH looks for in `assets` beside the binary or in `../share/kics/assets`. ASH does not install KICS yet, so you put both there. Once the download rows listed under "Central registration still owed" exist, installing the module's tool puts both in place:

<!-- doctest: illustrative reason="downloads and installs the scanner's tool" -->
```bash
ash dependencies install --config-overrides "ash_plugin_modules+=[automated_security_helper.plugin_modules.ash_kics_plugins]" --tool kics
```

## Configuration

```yaml
scanners:
  kics:
    enabled: true
    options:
      # Seconds each KICS run may take (default 1800; null for no limit). The source
      # and the converted directory are scanned in separate runs, each with this
      # limit; making the copy is not counted.
      scan_timeout: 1800
      # Scanner-level severity threshold override.
      severity_threshold: null
```

KICS has no other options here: ASH fixes the queries, the config and the ignore handling so the scanned repository does not choose them.

## Links leaving the tree

KICS can read any link that leaves the scanned directory. It opens a path that a JSON or YAML value in the tree names, joined to the directory of the file that holds the value, through a link of any name, to a file or to a directory, so a value `creds/config.json` reads through a link `creds`. On its own walk it opens a link to a file whose name ends in a file type it scans (`.json`, `.yaml`, `.yml`, `.tf`, `.tfvars`, `.bicep`, `.dockerfile`, `.ubi8`, `.debian`, `.proto`, `.sh`, `.cfg`, `.conf` or `.ini`) or has no extension. And it follows every link below a Helm chart (a directory holding `Chart.yaml`), so a link leaving the tree in a directory that a link below a chart leads to is read as well. It has no option that leaves one link out. So ASH does not give KICS the scanned directory but a copy of its regular files that holds no link, and runs KICS from inside the copy. A link that leaves the directory is left out of the copy, whatever it is named and wherever it is, and is listed as not scanned with a reason and named in one warning per run. The interpreter link of a virtual environment, a Nix `result` link and a Bazel `bazel-*` link are described plainly there: they are not what KICS scans, and nothing needs to change. A link that stays inside the directory is left out of the copy too, and listed: what it leads to is copied at its own path, and KICS scans it there.

The copy lives under the system temporary directory and is removed when the run ends, however it ends. The cost is a copy of the directory's regular files on each run, once for the source directory and once for the converted one. Findings are reported at the paths in the scanned directory, and no temporary-directory path reaches a report. A file with a second hard link, one that is not a regular file and one ASH cannot read are left out and listed as well, and so is a JSON or YAML file that names a path outside the directory (a value joined to the file's directory with enough `..` components): ASH reads such a file before it copies it, and it does not read one over 16 MiB, which it lists as unchecked.

## Central registration still owed

This module touches nothing outside its directory and its tests. Until an integration change adds the rows below, the scanner builds and scans (with a `kics` and its `assets` already on the machine) but `ash dependencies install --tool kics` has nothing to install:

- `utils/tool_downloads.py`: a `kics` entry in `TOOL_VERSIONS` (`v2.1.20`), `_ASSET_TABLES` (the six `kics_2.1.20_<os>_<arch>` archives; the release names them `linux_amd64`, `darwin_arm64`, `windows_amd64` and so on) and the digest tables, plus the pinned `assets` (queries and libraries) download that unpacks beside the binary, and a `THIRD_PARTY_LICENSES["kics"]` row (Apache-2.0).
- `utils/scanner_names.py`: `"kics": "IAC"` in `SCANNER_TOOL_TYPES`.
- `core/scanner_inventory.py`: the module in the community plugin list.
- `tests/unit/walked_package.py`: `"plugin_modules/ash_kics_plugins"` in `PACKAGE_DIRS` (until it is there, whole-tree collection stops with "not named in PACKAGE_DIRS").
- The shared register tests keep one row per scanner, and each fails until its row exists: `CORPORA["kics"]` in `test_scanner_facets_corpus_consistency.py` (`CorpusSpec("kics", sarif=("captured/*.sarif",))`); `_NATIVE_FIXTURES["kics"]` in `test_scanner_operational_facets_consistency.py` (`("kics/captured/positive.sarif", opsf.OutputFormat.SARIF)`); `_DROPPED_FIXTURES["KicsScanner"]` in `test_scanner_facets_resource_id_conformance.py` (`("kics/captured/positive.json", "search_key", "aws_s3_bucket[b].acl=public-read")`); and the scanner count, 22 to 23, in `test_scanner_facets_registry_totality.py` and `test_scanner_operational_facets_consistency.py`. With `CORPORA["kics"]` added, the corpus check reads every `kics` cell `ok` (measured over the committed captures).
- When the rows exist, the register row (`runtime`, `platforms` and `provenance.source`) and the texts that now say you install KICS change with them: the two install hints in `kics_scanner.py`, the opening paragraph of this README and of the plugin page, and the page's container and Nix bullets.

## Documentation

What KICS sends and how ASH turns it off, severity, what the scanned tree can and cannot hide, suppressions, offline use and the license: [the KICS plugin page](https://awslabs.github.io/automated-security-helper/docs/plugins/community/kics-plugin/).
