# codepipeline-executor

Fans an ASH scan out across N parallel CodeBuild jobs, then merges the shards into
a single verdict.

Consumes the `image_uri` output of `ash-image-pipeline`.

## Stage layout

```text
Source  ->  CodeCommit (existing repository, read only)
Scan    ->  N CodeBuild actions, all at run_order 1 (parallel)
            each: ash scan fs . --shard-index <i> --shard-count <n>
            (ash scan --source-dir . before ASH 3.9; the action asks the image's ASH which it has)
Merge   ->  one CodeBuild action
            runs: ash results merge --results <shard-0> ... --results <shard-n-1> --output-dir merged
            (ash merge before ASH 3.9; the action asks the image's ASH which it has)
```

## The shard contract

Fixed, and the module holds to it exactly:

- `--shard-index` is **zero-based**. Indices 0 through `shard_count - 1` each run
  exactly once.
- `--shard-index` and `--shard-count` are **required together**. Both are always
  passed.
- `--results` is **repeatable** and accepts a **file or a directory**. The merge
  action passes one directory per shard.

## ASH owns the verdict, not this module

**A shard that happens to own no findings exits 0.** So a shard's exit code says
nothing about the scan as a whole. Gating the pipeline on shard exit codes would
report a clean scan every time the findings landed in some other shard — a false
pass, which is the worst failure a security gate can have.

So shards run with `--no-fail-on-findings` and findings never fail a shard action.
A shard *does* fail on a real crash: with that flag in effect a non-zero exit means
a genuine failure rather than findings, so it is safe to propagate, and failing
there stops the pipeline before anything forms a verdict from incomplete data.

The verdict is the exit code of `ash results merge` (`ash merge` before ASH 3.9),
propagated unchanged:

| Exit | Meaning |
|---|---|
| 0 | No actionable findings at or above `min_severity` |
| 1 | The result is incomplete, so findings are **unknown**: shard coverage has a gap, a scanner in the merged result did not finish, a rule could not be evaluated, or a content database is past its age limit |
| 2 | Actionable findings at or above `min_severity` |
| 5 | Usage error — ASH refused the merge command line, so nothing was merged |
| 70 | Not a status ASH gives: the check of which merge command the image's ASH has (see below) got no answer, so no merge ran |

Exit 5 comes from ASH releases after 3.7.1. ASH 3.7.0 and 3.7.1 have no `ash
merge`, and report that as exit 2.

**Nothing in this module re-derives that judgment**, and that is deliberate. ASH
routes the merged verdict through `_compute_exit_code`, the same function
`ash scan` uses, specifically so a merged verdict and a scanned verdict cannot
disagree about the same findings. A severity comparison written into a buildspec
would be a third copy of a table that has already drifted once in this codebase —
`automated_security_helper/utils/severity_ladder.py` exists because of that
drift — and the next time it drifted, this pipeline would silently report a
different verdict than `ash scan` for identical findings.

`min_severity` maps directly onto `--min-severity` of `ash results merge` (`ash merge`
before ASH 3.9) for the same reason: one implementation of "does this breach".

### `min_severity` is a floor, so lower is stricter

The name reads like a tolerance, but ASH tests
`rank(finding) >= rank(min_severity)`, which inverts the direction. It is also not
the only floor. A finding first has to be at or above the scan config's
`global_settings.severity_threshold`, which defaults to `MEDIUM`, and it fails the
pipeline only when it clears both. With the default threshold:

| `min_severity` | Fails the pipeline on | |
|---|---|---|
| `low` | medium, high | strictest; the same as `medium` under the default threshold |
| `medium` | medium, high | |
| `high` | high only | laxest |

To fail the pipeline on low findings too, set `severity_threshold: LOW` under
`global_settings` in the base config.

`critical` and `high` share a rank in ASH's ladder, so they cannot be
distinguished here.

The default is `low`, matching ASH. On a gate the surprise has to run toward
failing a build for something you did not care about, never toward passing a build
that had findings. Raise it deliberately if that is what you want.

**Shard coverage is also ASH's check, not ours.** `merge_shard_results` raises
`ShardCoverageError` when the shard space is not fully covered and exits 1, with
the message being explicit that unknown findings are not the same as no findings.
That is stronger than anything this buildspec could do, because it reads the
`shard_index` and `shard_count` recorded *inside* each shard's own results rather
than trusting an external count or a marker file. An earlier version of this
module uploaded per-shard completion markers and checked them in shell; that was
removed as a duplicate.

One check does remain in the buildspec, because it is about the buildspec's own
input rather than about results: it **refuses to run on zero shards**.
`shard_count` is validated at `>= 1` in Terraform, but `SHARD_COUNT` reaches the
buildspec as an environment variable overridable at the project or action level,
below that validation. At zero, no `--results` would be passed at all.

`--fail-on-findings` is passed explicitly rather than left to ASH's default, which
falls back to the scan configuration. A base config carrying
`fail_on_findings: false` would otherwise make this pipeline green on every run
while still finding things.

The merged report is uploaded to S3 **before** the exit code is propagated, since a
threshold breach is exactly when someone wants the report.

## Why results travel through S3

A CodeBuild action accepts **1 to 5 input artifacts**. Passing shard results as
pipeline artifacts would cap the fan-in at five shards.

A CodePipeline stage permits **100 parallel actions**, and that quota is not
adjustable. So results go to
`s3://<bucket>/<results_prefix>/<pipeline-execution-id>/shard-<i>/`, and the merge
action reads them from there. `shard_count` is validated against 100 for that
reason.

The per-execution prefix comes from `#{codepipeline.PipelineExecutionId}`, an
implicit variable in CodePipeline's reserved namespace, passed to each action as an
environment variable override. That is what keeps two concurrent executions from
reading each other's shards.

## The ASH image is the build environment

Both projects set `image = container_image_uri` with
`image_pull_credentials_type = "SERVICE_ROLE"`, so `ash` is on PATH directly. No
Docker-in-Docker, no `privileged_mode`.

Two consequences follow, and both are easy to get wrong:

**No AWS CLI.** The ASH image ships `git`, `curl`, and `boto3` but not the AWS
CLI, so `aws s3 cp` is unavailable. S3 transfers go through
`files/ash_s3_sync.py`, a small boto3 helper embedded into the buildspecs.

**The image ENTRYPOINT does not run.** CodeBuild executes buildspec commands
through its own agent rather than the image's entrypoint — which is why a custom
image with its own entrypoint can run a buildspec at all. So
`ash-container-init`, which materializes the base config from SSM, would never
execute here. Both buildspecs therefore invoke it explicitly:

<!-- doctest: illustrative reason="excerpt of the two buildspecs; runs inside the ASH image in CodeBuild" -->
```bash
/usr/local/bin/ash-container-init ash scan fs . --output-dir ash_output \
  --shard-index "$SHARD_INDEX" --shard-count "$SHARD_COUNT" --no-fail-on-findings
# The merge passes one --results per shard, and --fail-on-findings when
# fail_on_findings is true.
/usr/local/bin/ash-container-init ash results merge --output-dir merged \
  --min-severity "$MIN_SEVERITY" --fail-on-findings --results shard-results/shard-0
```

Without that, `ASH_CONFIG` would not be set, and each shard would use the
repository's own config file if it has one, or ASH's defaults, instead of the
configuration you supplied: a wrong result with no error. With it, every shard uses
the base config and never reads the repository's own `.ash.yaml`. `ash results merge`
(`ash merge` before ASH 3.9) takes the scan config from the shard results rather than
from a file. Invoking it explicitly is also correct if a future CodeBuild release did
run the entrypoint, since the work it does is idempotent.

The two commands above are the ASH 3.9 spellings. An `ash_version` older than 3.9 has
only `ash scan --source-dir .` and `ash merge`, which 3.9 still runs with a
deprecation line and v4.0 removes. So each buildspec first asks the image's ASH which
it has: `ash scan fs --help` for a shard and `ash results merge --help` for the
merge. Only an answer picks the older spelling: a help that does not name the
command, or a usage error that refuses the word `fs` (`results` for the merge). A
probe that fails any other way, such as a crash or an out-of-memory kill, fails the
action with status 70 and the end of what it printed, and neither spelling runs. 70
is not one of ASH's own statuses, so it cannot be mistaken for the merge's exit 1, a
refusal to merge an incomplete result. Each action prints the spelling it chose and
why to stderr.

With `base_config_ssm_parameter_name` null, `ash-container-init` sets no
`ASH_CONFIG`, so both buildspecs write `{}`, ASH's defaults, to a temporary
directory outside the checkout and point `ASH_CONFIG` at it. Without a config
ASH would look for one in the scanned repository, which would then choose the
scanners, ignore paths and `fail_on_findings` the shards record and the merge
judges by. Scanners still read their own config files committed in the scanned
tree (bandit's `.bandit`, grype's `.grype.yaml`).

## Variables

<!-- doctest: options of=terraform:deploy/terraform/modules/codepipeline-executor complete -->
| Variable | Contract | Type | Default | Notes |
|---|---|---|---|---|
| `codecommit_repository_arn` | `CodeCommitRepositoryArn` | `string` | *required* | Must already exist. Read only. |
| `container_image_uri` | — | `string` | *required* | Used as the CodeBuild environment image. |
| `shard_count` | `ShardCount` | `number` | `4` | 1-100. See the quota note above. |
| `ash_offline_mode` | `AshOfflineMode` | `bool` | `false` | Sets `ASH_OFFLINE`. |
| `base_config_ssm_parameter_name` | `AshBaseConfigYaml` (indirect) | `string` | `null` | Same config for every shard. |
| `base_config_ssm_parameter_arn` | — | `string` | `null` | Scopes `ssm:GetParameter`. |
| `name_prefix` | — | `string` | `"ash-scan"` | |
| `source_branch` | — | `string` | `"main"` | |
| `min_severity` | — | `string` | `"low"` | Passed to `--min-severity` of `ash results merge` (`ash merge` before ASH 3.9), lower-cased. One of `critical`, `high`, `medium` or `low`, in any case; any other value fails at plan time. A floor, so lower is stricter, applied after `global_settings.severity_threshold`; see above. |
| `fail_on_findings` | — | `bool` | `true` | Passed explicitly so a base config cannot disable the gate. |
| `enable_eventbridge_trigger` | — | `bool` | `true` | Preferred over polling. |
| `build_compute_type` | — | `string` | `BUILD_GENERAL1_LARGE` | Scanners are CPU-bound. |
| `build_environment_type` | — | `string` | `LINUX_CONTAINER` | Must match the image architecture. |
| `shard_build_timeout_minutes` | — | `number` | `120` | |
| `merge_build_timeout_minutes` | — | `number` | `60` | |
| `results_prefix` | — | `string` | `"shard-results"` | |
| `results_retention_days` | — | `number` | `90` | Scan output accumulates per execution. |
| `artifact_bucket_force_destroy` | — | `bool` | `false` | |
| `kms_key_arn` | — | `string` | `null` | `null` uses SSE-S3. |
| `log_retention_days` | — | `number` | `30` | |
| `tags` | — | `map(string)` | `{}` | |

## Outputs

`pipeline_name`, `pipeline_arn`, `shard_count`, `shard_project_names`,
`merge_project_name`, `artifact_bucket_name`, `results_prefix`,
`merged_results_location_template`, `min_severity`, `fail_on_findings`,
`shard_log_group_name`, `merge_log_group_name`, `pipeline_role_arn`,
`shard_role_arns`, `merge_role_arn`. The two shard outputs are lists indexed by shard.

## Constraints and known limitations

**`shard_count` above 100 is impossible in one stage.** CodePipeline allows at
most 100 parallel actions per stage and the quota is not adjustable. Going wider
would need multiple stages, which serializes them and defeats the purpose.

**Sharding splits by scanner, not by file.** ASH's partitioning assigns whole
scanners to shards, so `shard_count` beyond the number of enabled scanners leaves
shards with nothing to do. They still cost a CodeBuild start and still upload an
empty result set, so nothing breaks — they are simply wasted. Size `shard_count`
against the number of scanners your configuration enables.

**One project and one role per shard.** Each shard build can write only
`<results_prefix>/<execution id>/shard-<index>/<its own build ARN>/`, so no shard can
replace another shard's results or the merged output the verdict is formed from.
The grant ends in `${codebuild:BuildArn}`, which IAM replaces with the calling
build's ARN, and the execution id is matched by one `?` per character of
CodePipeline's execution id format. The merge calls
`codepipeline:ListActionExecutions` on this pipeline to learn which build ran each
shard action of its execution, downloads only that build's keys, skips the keys of
a shard action's earlier failed runs, and fails on any other key under the
execution's prefix. IAM has no variable for the execution id, so a shard build could
write under another execution's id, but only under its own build ARN, which that
execution's merge does not read. The merge also refuses a key with an empty, `.` or
`..` segment. IAM cannot tell
two actions of one role apart, and a CodeBuild action runs as its project's role,
so this takes a project per shard. The index is a project environment variable;
the execution id arrives as a per-action `EnvironmentVariables` override.
CodePipeline enforces a 1000-character limit on an action configuration value,
which that override does not approach. The pipeline role may start builds of
`<name_prefix>-shard-*` and `<name_prefix>-merge` rather than of a listed ARN per
shard, so its inline policy stays the same size at any `shard_count`; a listed ARN
per shard would put it over IAM's inline-policy size limit at 100 shards with a long
`name_prefix`.

**The results bucket also holds pipeline artifacts.** One bucket with two
prefixes, versioning on because CodePipeline requires it on its artifact bucket.
`results_retention_days` expires the results prefix; artifacts are left to
CodePipeline.

**Every shard must read the same configuration.** Merging partial results only
makes sense if the shards agreed on what to scan. Both projects therefore receive
the same `base_config_ssm_parameter_name`. Overriding the configuration per shard
would make the merged verdict meaningless.

**The shard options and the merge command need ASH 3.8.0 or later.** Each shard action
passes `--shard-index` and `--shard-count` to `ash scan`, and the merge action runs
`ash results merge` (`ash merge` before ASH 3.9). ASH 3.7.0 and 3.7.1 have neither:
they ignore the shard options, so no shard scans only its part, and they have no
merge command, so the merge action fails. The module plans and applies against an
image built from one of them; the problem shows at run time.

## What is first-party and what is not

All first-party `hashicorp/aws`. No aws-ia module covers CodePipeline, CodeBuild,
or the S3 wiring between them.
