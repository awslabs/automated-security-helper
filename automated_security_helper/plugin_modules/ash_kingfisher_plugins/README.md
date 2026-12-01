# ASH Kingfisher Plugin

[Kingfisher](https://github.com/mongodb/kingfisher) finds secrets in files. It is maintained by MongoDB and licensed Apache-2.0. ASH runs it as `kingfisher scan` over the scan target: the files as they are on disk, not git history. The flags ASH passes were checked against v2.19.1.

## Enabling

This plugin ships with ASH and is loaded only when its module is listed. An `ash scan` that does not list it is unchanged.

```yaml
# a config file outside every git checkout and the scanned directory, passed with --config
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_kingfisher_plugins
```

or, for one run:

<!-- doctest: illustrative reason="runs a full ash scan of the current directory" -->
```bash
ash scan --ash-plugin-modules automated_security_helper.plugin_modules.ash_kingfisher_plugins
```

Only the operator can load this module. A config file inside the scanned tree or any git checkout, such as the repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry there that names the package, or a module inside it, is dropped with a warning, and the scan reports itself incomplete, naming the entry (with `fail_on_incomplete_scanners` on, the default). A config an MCP client delivers with such an entry is refused whole under the server's default policy. Kingfisher sends candidate credentials to the providers that issued them once the operator turns validation on, and never in an offline scan.

With the module listed, `kingfisher` runs by default. `scanners.kingfisher.enabled: false` turns it off again. It runs beside the builtin secret scanners, so a secret more than one finds is reported by each.

## Installing the tool

ASH pins Kingfisher v2.19.1 in `utils/tool_downloads.py`: `ash dependencies install --config-overrides 'ash_plugin_modules+=["automated_security_helper.plugin_modules.ash_kingfisher_plugins"]' --tool kingfisher` downloads the release archive for the current platform, refuses a digest mismatch (archive and executable both), and puts `kingfisher` on `PATH`; the container image installs it the same way. A `kingfisher` already on `PATH` is left alone. Without either, the scanner is reported `MISSING`.

## Configuration

```yaml
scanners:
  kingfisher:
    enabled: true
    options:
      # Validate findings against each provider's live API (operator only; off,
      # or in an offline scan, ASH passes --no-validate and no credential leaves
      # the host).
      validate_credentials: false
      # Seconds for the whole Kingfisher scan (default 1800; null for no limit).
      scan_timeout: 1800
      # Scanner-level severity threshold override.
      severity_threshold: null
```

In an offline scan (`ash scan --offline`, `ASH_OFFLINE=YES`, or `scanners.kingfisher.options.offline: true`) Kingfisher never validates: ASH passes `kingfisher scan --no-validate` whatever `validate_credentials` says, and one INFO line in the scan log says the option was not used.

## Links leaving the tree

Kingfisher follows no link while it walks, to a file or to a directory, so ASH gives it no exclusion for one and refuses nothing for one, except in two cases. The first is a link that leaves the scanned directory and is named `.git` or lies inside a directory named `.git` (compared without regard to case), at any depth. Kingfisher's repository audit opens what a `.git` link leads to and reads a repository's HEAD and shallow state through links, so ASH does not run Kingfisher on that directory, and the error names the link. A `.git` link that stays inside the scanned directory counts when the directory it leads to holds such a link: with `.git` leading to `gitdata`, a link `gitdata/HEAD` that leaves the directory is read as `.git/HEAD`, and the error names the link and the path Kingfisher reads it by. In a `git worktree` checkout, whose `.git` is a file naming the main repository's git directory, Kingfisher reads that repository's git data. ASH does not refuse that case. The second is a link of any name that ASH cannot finish checking for the first. ASH checks each link that leaves the scanned directory at the path where ASH found it and at every path a link to a directory inside the scanned directory gives it, and that search follows at most `MAX_LINK_DEPTH` links in one chain and at most `MAX_REACHING_PATHS` paths in all for the scanned directory (both in `utils/link_exclusions.py`). When the search goes over either bound, ASH cannot tell whether Kingfisher reads the link, so it does not run Kingfisher on that directory, and the error names the link and the bound.

## Documentation

Live validation, severity, exit codes, suppressions and offline use: [the Kingfisher plugin page](https://awslabs.github.io/automated-security-helper/docs/plugins/community/kingfisher-plugin/).
