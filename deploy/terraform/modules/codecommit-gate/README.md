# codecommit-gate

Scans every pull request on an existing CodeCommit repository with ASH and posts
the result back to the pull request.

Flow: EventBridge rule on `CodeCommit Pull Request State Change` -> container
Lambda -> `ash scan` -> `PostCommentForPullRequest`, and optionally an approval
rule.

## Your repository is never created or deleted

`codecommit_repository_arn` names a repository you already have. There is no
`aws_codecommit_repository` resource in this module and there will not be one.
Every CodeCommit permission on the gate's role is scoped to that single ARN, and
the actions are reads plus `PostCommentForPullRequest`, and
`UpdatePullRequestApprovalState` when `manage_approval_state` is true.

The one thing that touches your repository's configuration is the optional
approval rule template association, behind `create_approval_rule_template`, which
defaults to `false` and is reversible.

CodeCommit is available to new customers again, so nothing here is deprecated.

## Why there is a second image build

Lambda cannot invoke the shared ASH image. That image is not built from an AWS
Lambda base image, so it carries no runtime interface client, and without one
Lambda has nothing to hand an invocation to.

This module therefore runs its own small CodeBuild project that layers two things
onto the shared image:

- `awslambdaric`, the runtime interface client, which becomes the entrypoint. The
  shared `ash-container-init` entrypoint still runs first, so the base config
  from SSM is on disk, and `ASH_CONFIG` points at it, before the client starts
  accepting invocations. Every `ash scan` the gate runs is given a config file
  outside the clone with `--config`, so the pull request's own `.ash.yaml` is
  never read: with a base config set, the handler reads the parameter again for
  each scan and passes that; without one, it passes `{}`, ASH's defaults.
- `git-remote-codecommit`, so `git clone codecommit::<region>://<repo>` signs with
  the Lambda role's own credentials. The alternative is long-lived Git credentials
  or the AWS CLI credential helper, and the ASH image ships neither the CLI nor a
  reason to hold static credentials.

Keeping this separate from `ash-image-pipeline` is deliberate. Neither addition is
useful to the other three targets, and `pip install` needs a reachable index at
build time, which would break an otherwise offline image build for all of them.

Set `base_image_codebuild_project_arn` and the gate image rebuild is chained off
the shared image's successful builds through an EventBridge rule on
`CodeBuild Build State Change`. Without that, a daily base rebuild would leave the
Lambda on an image whose base has been replaced — which is the staleness the
schedule exists to prevent.

## Three outcomes, and why the exit code is not enough

The verdict is `ash scan`'s exit code, mapped directly:

| `ash scan` exit | Outcome | Comment says |
|---|---|---|
| 0 | `pass` | No actionable findings at or above `min_severity` |
| 2 | `findings` | Actionable findings, plus the severity table |
| 5 | `error` | A usage error: ASH refused its command line, most likely a token in `ash_scan_extra_args` |
| anything else | `error` | Explicitly **not** a pass, with the exit code and log tail |

Exit 5 comes from ASH releases after 3.7.1, which refuse an option or value they do
not accept. ASH 3.7.0 and 3.7.1 ignore an unknown option and exit 2 for the usage
errors they do report, so on those releases such an error reads as `findings`; both
outcomes revoke.

**The handler does not compare severities to reach that verdict.** It hands
`--min-severity` to ASH and reports what ASH decided. `ash scan` routes its exit
code through `_compute_exit_code` — the same function `ash merge` uses — so this
gate cannot disagree with a scan, or with the `codepipeline-executor` module, about
identical findings. A severity table reimplemented here would be another copy of
the one `automated_security_helper/utils/severity_ladder.py` exists to consolidate,
and when it drifted this gate would pass pull requests that `ash scan` fails.

Severity counts *are* read from the results file, but only to render the comment
table. A missing table never downgrades a clean verdict.

### `min_severity` is a floor, so lower is stricter

The name reads like a tolerance, but ASH tests
`rank(finding) >= rank(min_severity)`, which inverts the direction. It is also not
the only floor. A finding first has to be at or above the config's
`global_settings.severity_threshold`, which defaults to `MEDIUM`, and it fails the
gate only when it clears both. With the default threshold:

| `min_severity` | Fails the gate on | |
|---|---|---|
| `low` | medium, high | strictest; the same as `medium` under the default threshold |
| `medium` | medium, high | |
| `high` | high only | laxest |

To fail the gate on low findings too, set `severity_threshold: LOW` under
`global_settings` in the base config.

`critical` and `high` share a rank in ASH's ladder, so they cannot be
distinguished here. Findings below the threshold still appear in the comment; they
just do not fail the gate.

The default is `low`, matching ASH. On a gate the surprise has to run toward
failing a pull request for something you did not care about, never toward passing
one that had findings.

ASH returns 1 from `_compute_exit_code` when it produced no results at all, so a
crashed scan lands in `error` rather than being mistaken for either real outcome.
Reporting "no findings" for a scan that never ran would be the worst thing this
gate could do.

For the same reason, when `manage_approval_state` is on, approval is set to
`APPROVE` only on `pass`, and to `REVOKE` on `findings` and on `error` alike. This
paragraph used to say an `error` left the state untouched, on the reasoning that an
infrastructure failure should not look like a security judgment; the code does not
do that and should not. A pull request approved on an earlier clean commit, then
pushed to, would keep the approval the gate itself granted on code it has now
declined to assess — invisible to a reviewer reading the pull request. An
over-eager `REVOKE` is visible and self-correcting: the next clean run re-approves.

## The scan does not run with the environment the image gives it

Lambda runs a container image with a read-only root filesystem — only `/tmp` is
writable — and replaces `PATH` with its own. Every path the ASH image points a
scanner at is therefore unwritable at scan time: the three data caches the base
image sets (`GRYPE_DB_CACHE_DIR`, `SEMGREP_RULES_CACHE_DIR` and
`OPENGREP_RULES_CACHE_DIR`, under `/deps`), `HOME`, and uv's cache and tool
directory. A scan that inherits them reports most scanners `MISSING` or `ERROR`
and grype `PASSED` with zero findings.

So the handler builds the scan's environment itself, redirecting all of those into
`/tmp` and then seeding each redirected path from the location the image recorded
at build time. The `ash-image-pipeline` module records those locations, and the
image's original `PATH`, as environment variables in the shared image. They are read
off the build stage rather than hardcoded, because `ash_image_target` decides which ASH
stage is wrapped and the stages do not agree on `HOME`. Baked directories are
symlinked and baked files are copied, so a scanner that rewrites its own rules
file writes to `/tmp` rather than failing against the read-only layer.

**`ash_offline_mode = true` now fails the gate when the databases are not
reachable.** Redirecting a cache makes it writable and, on its own, makes it
empty — and grype with no vulnerability database reports no findings, which on a
gate is indistinguishable from a clean repository. With `ASH_OFFLINE` set, the
handler checks each redirected cache after seeding and reports `error` if any is
still empty, rather than scanning. That is a behavior change for an adopter whose
base image was built with `ash_offline_mode = true` on the gate but without the
databases in the image: it used to pass, and it was passing without scanning.
Rebuild the shared image with `ash_offline_mode = true` so the database and
rulesets are baked in, or set it to `false` so the scanners may fetch them. An
online scan with an empty cache logs a warning and proceeds, because it can still
fetch what it needs.

## Variables

<!-- doctest: options of=terraform:deploy/terraform/modules/codecommit-gate complete -->
| Variable | Contract | Type | Default | Notes |
|---|---|---|---|---|
| `codecommit_repository_arn` | `CodeCommitRepositoryArn` | `string` | *required* | Must already exist. Never created or deleted. |
| `base_image_uri` | — | `string` | *required* | Shared ASH image, the base for the gate image. |
| `base_image_codebuild_project_arn` | — | `string` | `null` | Set it to chain the gate rebuild off the base rebuild. |
| `ash_offline_mode` | `AshOfflineMode` | `bool` | `false` | Sets `ASH_OFFLINE`. |
| `base_config_ssm_parameter_name` | `AshBaseConfigYaml` (indirect) | `string` | `null` | From the image module. |
| `base_config_ssm_parameter_arn` | — | `string` | `null` | Scopes `ssm:GetParameter`. |
| `name_prefix` | — | `string` | `"ash-pr-gate"` | |
| `trigger_events` | — | `list(string)` | `["pullRequestCreated", "pullRequestSourceBranchUpdated"]` | Created and source branch updated: the two that change what would merge. |
| `min_severity` | — | `string` | `"low"` | Passed to `ash scan --min-severity`, lower-cased. One of `critical`, `high`, `medium` or `low`, in any case; any other value fails at plan time. A floor, so lower is stricter, applied after `global_settings.severity_threshold`; see above. |
| `fail_on_findings` | — | `bool` | `true` | Passed explicitly so a base config cannot disable the gate. |
| `create_approval_rule_template` | — | `bool` | `false` | Changes your repository's settings. |
| `manage_approval_state` | — | `bool` | `false` | Approves on `pass`; revokes on `findings` and on `error`. |
| `approval_rule_approvals_required` | — | `number` | `1` | Template only. |
| `lambda_timeout_seconds` | — | `number` | `900` | Lambda's hard maximum. See limitations. |
| `lambda_memory_mb` | — | `number` | `4096` | Also sets CPU share; ASH is CPU-bound. |
| `lambda_ephemeral_storage_mb` | — | `number` | `4096` | `/tmp` holds the clone and the output. |
| `lambda_architecture` | — | `string` | `"x86_64"` | Must match the base image. |
| `reserved_concurrent_executions` | — | `number` | `-1` | Worth setting on a busy repository. |
| `ash_scan_extra_args` | — | `string` | `""` | Options the gate owns are refused, `--changed-files-only` and `--base-ref` among them; see limitations. An option ASH does not accept makes every scan exit 5 (ASH releases after 3.7.1). |
| `max_comment_chars` | — | `number` | `10000` | Defensive; the API documents no limit. |
| `image_tag` | — | `string` | `"latest"` | |
| `ecr_image_tag_mutability` | — | `string` | `"MUTABLE"` | Needed for the chained rebuild. |
| `ecr_kms_key_arn` | — | `string` | `null` | Customer managed KMS key for the gate's ECR repository; `null` uses AES256. Set it at the first apply: changing it later replaces the repository. |
| `ecr_force_delete` | — | `bool` | `false` | |
| `image_retention_count` | — | `number` | `10` | |
| `build_timeout_minutes` | — | `number` | `30` | |
| `log_retention_days` | — | `number` | `30` | |
| `vpc_id` | `VpcId` | `string` | `""` | Opt-in VPC placement, with `vpc_subnet_ids`. Empty leaves egress open. Set, the module creates a security group in it whose only egress is TCP 443 to `scan_egress_cidr` (`scan_security_group_id` output, to widen it); your routes must reach what that CIDR names. Not deploy-tested: the ENI grant is pinned with `aws:RequestedRegion`, which AWS does not document for Lambda's service-side calls; if VPC attachment fails on `ec2:CreateNetworkInterface`, please report it. |
| `vpc_subnet_ids` | `VpcSubnetIds` | `list(string)` | `[]` | Subnets in `vpc_id`. Set together with `vpc_id`, or neither. |
| `scan_egress_cidr` | `ScanEgressCidr` | `string` | `""` | Required with `vpc_id`. The IPv4 CIDR the function may reach on TCP 443. It calls CodeCommit (API and `git-codecommit`), and Systems Manager only when `base_config_ssm_parameter_name` is set (it then reads that parameter on every scan); the Lambda service pulls the image and delivers logs. With `ash_offline_mode = false` the scanners also download from public hosts outside AWS. Use your VPC CIDR for an offline image with interface endpoints, or `0.0.0.0/0` for an online image behind a NAT gateway. |
| `tags` | — | `map(string)` | `{}` | |

## Outputs

`function_name`, `function_arn`, `role_arn`, `gate_image_uri`,
`gate_ecr_repository_url`, `gate_image_codebuild_project_name`,
`bootstrap_command`, `event_rule_arn`, `repository_name`,
`approval_rule_template_name`, `log_group_name`, `scan_security_group_id` (null unless `vpc_id` is set).

## Constraints and known limitations

**Lambda's 900 second ceiling is the real constraint on this target, and it is
not adjustable.** The clone plus a scan of the whole source branch has to fit: the
gate refuses `--changed-files-only` and every other option that narrows the scan.
One setting makes that more reachable, and the other is the fallback:

1. More `lambda_memory_mb`, since Lambda allocates CPU in proportion to memory
   and ASH is CPU-bound.
2. For repositories where that is not enough, use the `codepipeline-executor`
   module instead. CodeBuild's action timeout is measured in hours, not minutes.

**The scan cannot be narrowed from `ash_scan_extra_args`.** This gate can approve
a pull request, so the handler decides every option that changes what is scanned
or how the verdict is reached, and refuses them in `ash_scan_extra_args`:

- `--changed-files-only` and `--base-ref`, refused because they drop findings
  outside the diff before the exit code is computed, and `--baseline`, which
  drops findings a saved results file already holds;
- the scanner selection, the shard options, `--phases` and `--use-existing`;
- `--config`, `--config-overrides`, `--cli-json-input` and `--ash-config-from-host`,
  which decide the configuration the scan reads;
- the content database staleness flags; to accept an over-age database, set
  `content_db_staleness: warn` in the base config;
- `--honor-ignore-files` and `--no-honor-ignore-files`, since the gate passes
  `--no-honor-ignore-files` itself (see below);
- `--offline` and `--no-offline`, because offline mode changes which rules and
  checks some scanners run, and the gate decides it through `ash_offline_mode`;
  `--offline-semgrep-rulesets` is reserved with them, a container-mode setting
  with no effect of its own in the local mode the gate scans in;
- `--ash-plugin-modules`, which imports plugin code that can change what a scan
  reports;
- the hidden options that hold the gate's config, or one file of its chain, to the
  limits of a config the scanned repository wrote or of one in another git checkout;
- `--allow-in-tree-tools`, since nothing in the scan should run code from the pull
  request;
- `--help`, `--version` and `--generate-cli-skeleton`, which end the run with exit 0
  before any scanner starts;
- the options it passes itself.

`GATE_OWNED_SCAN_OPTIONS` in `files/ash_pr_gate.py` is the full list of long
spellings, and `GATE_OWNED_SHORT_OPTIONS` there adds `-c`, the short form of
`--config`, which is matched by prefix. A refused option is not dropped: the scan
reports an error outcome on every pull request, and any approval the gate gave is
revoked, until the option is removed.

**Every scan includes the files the repository's own ignore files list.** By
default ASH leaves out of its scan set the files that a `.gitignore` or `.ignore`
in the scanned tree matches, with two exceptions: it keeps a `*.template.json` file
unless the file is under a directory the root `.gitignore` excludes, and it still
walks such a directory when it is a CDK cloud assembly (named `cdk.out`, or holding
`cdk.out` and `manifest.json` files), all but its `asset.*` directories, so the
templates in it are kept. Those ignore files come with the pull request. So the handler
passes `--no-honor-ignore-files` on every scan, which outvotes `honor_ignore_files`
in the base config. The scanners that read ASH's scan set (detect-secrets,
cfn-nag, cdk-nag, cfn-lint, cfn-guard, actionlint, zizmor, npm-audit and the
converters, as `ash scan --help` lists them) then read those files too. semgrep
and opengrep are passed their own option, `semgrep --no-git-ignore` and
`opengrep --no-git-ignore`, and keep the default exclusions ASH gives them, such
as `node_modules/` and `vendor/`. bandit, checkov, gitleaks, grype and trivy walk
the tree themselves either way. ASH's own exclusions, such as
`.git` and its output directory, still apply. To leave a path's findings out, use
`global_settings.ignore_paths` in the base config. The comment says the
repository's ignore files were not applied. This changes every deployment: a file
that a repository commits although its own `.gitignore` or `.ignore` lists it,
such as vendored or generated code, is now scanned, which can add findings, and
scan time against the 900 second ceiling.

**The clone is not shallow.** CodeCommit does not reliably permit fetching an
arbitrary commit SHA directly, so the pull request's source branch is cloned in
full and the SHA is then checked out from that history. Clone time therefore
scales with repository history, and it is the main cost driver here.

**The gate image build needs network access to a Python index**, for
`awslambdaric` and `git-remote-codecommit`, even when `ash_offline_mode` is true.
`ash_offline_mode` affects how ASH behaves at scan time; it does not make this
build offline.

**`/tmp` is reused across warm invocations.** The handler removes its working
tree at the start of each run, because otherwise a previous pull request's
checkout would be scanned alongside the current one.

**The comment length cap keeps the comment under the API's limit.** CodeCommit
rejects a pull-request comment longer than 10,240 characters, and a rejected call
would lose the result. The default `max_comment_chars` of 10,000 is below that limit;
the module does not check a higher value against it.

**The severity-count parse is display-only and tolerates two shapes.** ASH's
results model permits extra fields and has carried severity counts both nested
under `severity_counts` and flat on `summary_stats`. The handler accepts either,
and if it finds neither it simply omits the table from the comment. That is safe
precisely because these counts do not decide anything — the verdict is already
`ash scan`'s exit code, so a report-shape change costs a table, not a correct
pass or fail.

**The ignore-file line is display-only too.** It comes from the same results
file's `metadata.ignore_file_exclusions` record. A results file without that
record, or with one the handler cannot read, gets no line, and the verdict is
unchanged. With the ignore files off, ASH records that they were not applied and
left no file out; it keeps no list of the files they would have left out, so the
comment cannot name them.

## What is first-party and what is not

All first-party `hashicorp/aws`. No aws-ia module covers CodeCommit, EventBridge,
or Lambda.
