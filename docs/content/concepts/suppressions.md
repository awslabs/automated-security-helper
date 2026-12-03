# Suppressions, ignore paths, and scanner exclusions

ASH has four ways to keep a finding from failing a scan, and they differ in what they leave behind. A suppression keeps the finding in the results and marks it suppressed, with your reason. An ignore path removes the finding from the results. A rule+path exclusion removes only one rule's findings under a path. A scanner's own exclusion keeps the scanner from looking at the file, so there is no finding at all. This page explains how each one works and how it shows up in the gate and the reports. To write them, see [Suppress findings](../how-to/suppress-findings.md).

## How they differ

| | Suppression | Ignore path | Scanner exclusion |
|---|---|---|---|
| Set in | `global_settings.suppressions`, or an inline `ash-ignore` comment | `global_settings.ignore_paths` | the scanner's options, such as bandit `excluded_paths`, checkov `skip_path`, semgrep and opengrep `exclude`, syft `exclude`, and guarddog `excluded_paths` |
| Matches | a path, optionally narrowed by rule ID, line range, package, or [symbol](../reference/symbol-resolution.md) | a path | what the scanner's tool matches |
| Is the file scanned? | Yes | Passed to every scanner; some skip the files, others scan them | No |
| Is the finding in the results? | Yes, marked suppressed with the reason | No | No, it never existed |
| Counts toward the gate? | No | No | No |
| Expiration | Enforced | Enforced | Enforced for bandit `excluded_paths`, checkov `skip_path`, syft `exclude`, and guarddog `excluded_paths`; none for the others |

A fourth mechanism sits between a suppression and an ignore path: a rule+path exclusion in `global_settings.exclusions`. It names a rule ID (a glob is allowed), a path matched like a suppression's, an optional scanner, and a required reason, and it removes the matching results from SARIF instead of keeping them marked suppressed. It exists for finding classes that are always benign in a known place -- bandit B101 (`assert`) under `tests/`, say, where the risk is asserts stripped by `python -O` in shipped code and tests are not shipped -- so thousands of such results do not sit in SARIF consumers and dashboards as suppressed noise, and so the other rules under the path are still reported, which an ignore path would drop too. A result is dropped only when every location that names a file is under the path; `expires` works as on every entry; each drop is logged at verbose level. Runtime overrides of `/global_settings/exclusions` are denied, and an exclusion from a client-delivered config marks the result as a client-supplied suppression instead of dropping it, so the results show what the client chose to hide.

```yaml
global_settings:
  exclusions:
    - rule_id: B101            # required; a glob such as B1* is allowed
      path: "**/tests/**"      # required; matched like a suppression's path
      scanner: bandit          # optional; omit to cover any scanner
      reason: "pytest assert idiom; tests are not shipped"
      expires: "2027-12-31"    # optional, YYYY-MM-DD, quoted
```

A scanner's own inline suppression comment works one of two ways, depending on the tool. bandit (`# nosec`) and detect-secrets (`# pragma: allowlist secret`) drop the finding, so ASH never sees it, as with a scanner exclusion. semgrep and opengrep (`# nosemgrep`) and checkov (`checkov:skip=<check>:<reason>`) report the finding with a SARIF suppression, and ASH keeps it in the results as a suppressed finding with the tool's justification, which can be empty. Either way the finding does not count toward the gate. For other scanners, see the tool's own documentation.

## How a suppression matches

Paths are matched relative to the scanned directory and case-sensitively, so `tests/**` does not match `Tests/`, and a path that starts with `./` matches nothing. In a pattern without `**`, `*` also matches across directory separators, so `src/*.py` matches `src/sub/deep/app.py`. `**` matches any depth. A pattern with no glob character names a path and the directory of that name: `tests` matches a file named `tests` and every finding below `tests/`, and `tests/` matches the findings below the directory only, as it does in an ignore path. Both are anchored, so neither matches anything in `pkg/tests/`; `**/tests/**` covers a `tests` directory at any depth, and `tests/**/*` is another spelling of the files below the top-level one.

A suppression with a `rule_id` matches only findings with that rule ID. The rule ID is a case-insensitive pattern with no scanner prefix, so it matches whichever scanner reports that ID. A suppression without `rule_id` matches every rule in its path. With `line_start` and `line_end`, a finding matches when its lines overlap the range; `line_start` alone runs to the end of the file, and a finding with no line never matches a line-scoped suppression. A finding gets only the first suppression that matches it.

Because ASH does not deduplicate findings, the same problem reported by two scanners is two findings with two rule IDs. A suppression written for one scanner's rule ID leaves the other one in place. See [How ASH works](how-ash-works.md#findings-are-merged-not-deduplicated).

## Scoping a suppression to a resource

IaC findings carry a resource identity: for cdk-nag, the CDK construct path and the CloudFormation resource type. A suppression's `scope` narrows it to that identity, so one wildcard policy on one role can be accepted without accepting every `AwsSolutions-IAM5` in the template:

```yaml
global_settings:
  suppressions:
    - rule_id: AwsSolutions-IAM5
      path: "cdk.out/*.template.json"
      reason: "Wildcard is scoped to the collector's own log group prefix"
      scope:
        resource_id: "Stack/CollectorTaskRole/DefaultPolicy/Resource"
        resource_type: "AWS::IAM::Policy"
```

`resource_id` and `resource_type` are universal: ASH matches them itself against the identity the finding carries, whatever engine produced it. Both are literal matches first, then globs with `[` and `]` taken literally; `resource_id` is case-sensitive, `resource_type` is not. A finding that carries no resource identity never matches a resource-scoped entry, the same safe direction as a finding with no line and a line-scoped suppression, and an engine gains support by writing the `ash_resource_id` and `ash_resource_type` properties into its SARIF results, not by changing ASH. The common case has first-class sugar: a top-level `resource_id` on the entry is folded into `scope.resource_id` (setting both to different values is an error), and `expiration` is accepted as a deprecated alias of `expires` when a config is read; the alias is removed in ASH v4.

A scope may also carry per-engine blocks, keyed by scanner name and owned by that scanner's plugin:

<!-- doctest: config kind=other reason="the scope key of one suppression entry, indented as it sits in the entry, not a whole ASH config" -->
```yaml
      scope:
        engines:
          cdk-nag:
            applies_to: "Action::logs:*"
            resource_path: "Stack/CollectorTaskRole/DefaultPolicy/Resource"
```

Listing engines enumerates the engines the entry covers: a finding from a scanner not listed does not match the entry, and a listed scanner's finding matches only when its plugin accepts the block. A listed scanner whose plugin is not installed (its module is never imported this run) suppresses nothing, with a warning naming it. A plugin that is imported but disabled for the run is still registered, so a scoped entry can still suppress that scanner's findings in stored results. cdk-nag's block takes `applies_to` (compared exactly, as cdk-nag's own `appliesTo`, against the granular qualifier cdk-nag appends to rule ids, so `rule_id: AwsSolutions-IAM5` plus a scope also covers `AwsSolutions-IAM5[Action::logs:*]` findings; the value is never read as a glob, so a literal ported from a cdk-nag config covers only its own qualifier) and `resource_path` (a glob over the construct path).

ferret-scan's block takes `confidence_level` (one of `low`, `medium`, `high`, or a list of them, matched case-insensitively against the band ferret-scan reported) and `validator` (the detector that produced the finding, as the result's `validator` property names it; exact, case-insensitive, never a glob). Both must match when both are present, and a finding that does not carry the named property never matches:

<!-- doctest: config kind=other reason="the scope key of one suppression entry, indented as it sits in the entry, not a whole ASH config" -->
```yaml
      scope:
        engines:
          ferret-scan:
            confidence_level: [low, medium]
            validator: aws_credentials
```

Everything about a scope fails closed. An empty `scope`, an empty `engines` map and an empty engine block are refused: match-all is the absence of the field, never an empty dict.

## Unknown keys: warn now, error at v4

A key a suppression or ignore-path entry does not declare is a defect to surface loudly: silently dropped (as ASH did through v3.7.x), a misspelled `rule_id` leaves a suppression covering every rule in its path. Today's default is to warn: the config loads, a warning names the key with a did-you-mean (and, for a key that belongs elsewhere, where it belongs), and the entry it sits in suppresses nothing until it is fixed, so a typo can only narrow what is suppressed. Set `fail_on_unknown_keys: true` to make it an error at config load instead. ASH v4 flips that default to true; the flag stays as an escape hatch. The warning says so itself: it ends with `This will become an error in ASH v4.`, so a config that warns today is one to fix before v4.

## Order of application

ASH applies these rules to each scanner's SARIF as it arrives, and again to the merged SARIF before the reporters run:

1. Findings located in ASH's own output directory are dropped, except in its `converted/` work directory and in files git tracks there. The rest are ASH's reports, not part of the code.
2. Ignore paths are checked against every location of a finding. A match drops the finding. ASH adds no ignore paths of its own here, so a dependency finding located in `node_modules/` stays unless you ignore that path. bandit and checkov skip `.venv/`, `venv/`, and `node_modules/` themselves.
3. Rule+path exclusions are checked: the rule ID, the optional scanner, and every location of the finding against the path. A match drops the finding.
4. Configured suppressions are checked against the finding's first location.
5. Inline `ash-ignore` comments are checked: `ash-ignore` on the finding's line, or `ash-ignore-next-line` on the line above it.
6. An npm-audit finding about a package that is only reachable through other findings is suppressed when every one of those findings is suppressed.

## Expiration

A suppression's `expires` is a date. On that date, by the host's local clock, the suppression stops matching, and the finding counts toward the gate again on the next scan. The config stays valid: the scan fails on the finding, and a warning at the start of the scan lists every suppression and ignore path that has expired. ASH also logs a warning at the start of a scan for the entries that expire within the next 30 days, and `ash config lint` reports suppressions and ignore paths that have already expired.

An ignore path's `expires` works the same way: on that date it stops applying, and the findings it dropped come back on the next scan. The entries of bandit `excluded_paths`, checkov `skip_path`, and syft `exclude` expire the same way, and stop excluding their files. An expired entry stays in the config file and in the results; only its effect stops.

Results written by another ASH version can hold an entry that this version refuses in a config file, such as one with an unknown key or a date in another format. `ash report`, `ash merge`, and the other commands that read results still load them, with a warning that names the problem, and never apply that entry.

## The gate

Only unsuppressed findings at or above the severity threshold count toward `fail_on_findings`. Suppressed findings, findings under an ignore path, and findings a scanner never reported do not count, whatever their severity. [Set the gate](../how-to/set-the-gate.md) covers thresholds.

`--ignore-suppressions` turns ASH's whole suppression step off. Configured suppressions, ignore paths, rule+path exclusions, and inline `ash-ignore` comments stop applying, so their findings come back and count toward the gate. So do [client-supplied entries](#client-supplied-entries), scanner exclusions from an MCP client's config included: ASH applies those itself, so the findings they would have marked are ordinary findings. For ignore paths this goes back to the files: ASH gives the scanners and converters no ignore paths, so every scanner reads the files under one and the converters convert the archives and notebooks there. It does not touch what the scanners did themselves: files a scanner skipped through its own exclusion options, and findings its inline comments hid, stay unreported, and findings a scanner reported as suppressed stay suppressed. The repository's `.gitignore` and `.ignore` files still remove files from the set ASH hands several scanners ([Coverage](../reference/coverage.md#what-decides-the-files)), and findings in ASH's own output directory stay out of the results. In container mode the flag reaches the scan inside the container and works there as in a local scan.

## In the reports

| Output | A suppressed finding |
|---|---|
| `ash.sarif` and `ash_aggregated_results.json` | Kept, with a `suppressions` entry: `kind: inSource` and a justification that starts with `(ASH)` for a configured suppression or `(ASH inline)` for an `ash-ignore` comment. A suppression the scanner reported keeps the scanner's own justification. |
| `ash.flat.json`, `ash.csv` | Kept, with `is_suppressed` and the justification |
| `ash.html` | Listed in a separate table of suppressed findings, with the justification |
| `ash.junit.xml` | A `<skipped type="suppression">` test case with the justification |
| `ash.ocsf.json` | Kept, with a suppressed status |
| `ash.gl-sast-report.json` | Kept at severity Info, unless `exclude_suppressed` is set |
| `ash.ghas.sarif` | Left out, unless `exclude_suppressed` is turned off |
| `ash.summary.md`, `ash.summary.txt` | Counted in the suppressed column only |

Findings under an ignore path, and findings a rule+path exclusion dropped, appear in none of these. The `unused-suppressions` reporter writes `ash.unused-suppressions.json` and `.md`, which list the configured suppressions that matched no finding. A suppressed result that states no finding is listed under Information and counted in no column.

## Client-supplied entries

When a scan's config includes a file an MCP client delivered, or has the `config_overrides` an MCP client sent to a workspace tool applied to it, each suppression, ignore path, and rule+path exclusion that the file or the overrides set is marked `client_supplied`, unless it matches an entry from an operator source, and so are scanner exclusions that the file or the overrides set. A marked ignore path or exclusion does not keep files from being scanned: the files are scanned, and each finding it covers is kept as a suppressed finding with a `(ASH, client-supplied config)` justification and `clientSupplied: true` in the SARIF. Marked findings do not count toward the gate, like other suppressed findings. [Configuration trust model](trust-model.md#client-supplied) explains when entries are marked and where the mark appears.

ASH marks entries in configs an MCP client delivered and in the `config_overrides` an MCP client sends to the workspace tools. In an `ash --workspace` scan it also marks the entries of a workspace policy file under the MCP workspace root, and under a remote MCP caller the entries of every policy file the workspace tools use. In any scan whose config includes a delivered file, it marks every entry that matches none in a config file of the scan that no client delivered, or in the server's own config, so an entry the operator's own `--config-overrides` add is marked too. In a CLI scan, a repository's own suppressions, ignore paths, rule+path exclusions, and inline suppressions apply the same way yours do, which matters when the repository is not yours; see [Scanning untrusted code](scanning-untrusted-code.md).
