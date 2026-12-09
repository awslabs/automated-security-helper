# Run ASH with Nx

This page adds ASH to an Nx workspace as a cacheable target. Nx runs one `ash scan` for each
project, reuses the result of an earlier passing scan while nothing in the target's
inputs has changed, and in CI runs only the scans that a change reaches.

Prerequisites:

- An Nx workspace with Nx installed in it, as every Nx workspace has. The examples run
  against Nx 24.
- ASH on the `PATH` of the machine that runs Nx, with Python 3.11 or later and git.
  [Install ASH](../install.md) covers the install methods, and
  [The recipe](other-ci.md#recipe) installs ASH and its scanner tools in a CI job. Keep ASH's
  virtual environment outside the projects: ASH does not run tools it finds inside the
  directory it scans, as [Tools inside the scanned directory](../../docs/advanced-usage.md#tools-inside-the-scanned-directory)
  explains.
- The scanners' tools. `ash dependencies install` installs the ones ASH can install, and
  [What the build host needs](other-ci.md#host) lists what each scanner needs.

## Add the target {#target}

Define the target once, in `targetDefaults` in `nx.json`, so that every project shares it:

<!-- doctest: config kind=nx save-as=nx.json -->
```json
{
  "defaultBase": "main",
  "targetDefaults": {
    "ash-scan": {
      "executor": "nx:run-commands",
      "options": {
        "command": "ash scan --mode local --no-progress --source-dir . --output-dir .ash/ash_output --fail-on-findings --fail-on-incomplete-scanners --no-allow-stale-content-db",
        "cwd": "{projectRoot}"
      },
      "cache": true,
      "inputs": [
        "{projectRoot}/**/*",
        "!{projectRoot}/.ash/ash_output/**/*",
        { "runtime": "ash --version" },
        { "runtime": "date -u +%F" }
      ],
      "outputs": ["{projectRoot}/.ash/ash_output"]
    }
  }
}
```

| Entry | What it does |
|---|---|
| `executor`, `command` | `nx:run-commands` runs the command once for each project that opts in. It is the scan the other CI pages run, on the project's directory, with its output in the default `.ash/ash_output` that `outputs` names. The three gate flags keep a pull request's own config from turning off the gate for findings, incomplete scans, and stale content databases; see [Who can change the gate](../set-the-gate.md#who). |
| `cwd` | `{projectRoot}` runs the command in the project's directory, so ASH scans that project and writes its output there. |
| `cache` | `true` lets Nx store a result and reuse it. |
| `inputs` | What the hash covers. [What Nx reuses](#cache) lists each one. |
| `outputs` | What Nx stores with the result and restores on a hit: the output directory, which holds the reports. |
| `defaultBase` | The branch that `nx affected` compares with when you pass no base. `main` is Nx's default; write your branch's name if it differs. |

## Opt projects in {#projects}

A project runs the target when its `project.json` lists it. An empty entry takes every
setting from `targetDefaults`. This workspace has two projects, `api` in `apps/api` and
`shared` in `libs/shared`; use your own names and paths:

<!-- doctest: config kind=nx save-as=apps/api/project.json runner=none reason="saved into the workspace the nx.json block runs in; Nx needs it there, and nothing runs it alone" -->
```json
{
  "name": "api",
  "targets": {
    "ash-scan": {}
  }
}
```

<!-- doctest: config kind=nx save-as=libs/shared/project.json runner=none reason="saved into the workspace the nx.json block runs in; Nx needs it there, and nothing runs it alone" -->
```json
{
  "name": "shared",
  "targets": {
    "ash-scan": {}
  }
}
```

A project that sets its own `inputs` for `ash-scan` replaces the ones above instead of adding
to them. Start its list with `"..."` to keep the ones above and add to them. A list without it
has to repeat all four, because Nx then ignores what the missing ones cover: a changed scanned
file, a different ASH version, or a new day. A `project.json` can also change the target's
`command`, so review a change to a project's `ash-scan` entry as a change to the gate.

To scan one project while you work, run `npx nx run api:ash-scan`.

## What Nx reuses {#cache}

Before it runs the target, Nx hashes the target's `inputs`. If it holds a stored result for
that hash, it prints the stored output, restores the files that `outputs` names, and does
not run the scan. These inputs decide the hash:

| Input | What a change does |
|---|---|
| `{projectRoot}/**/*` | The project's own files that `.gitignore` and `.nxignore` do not list. The files of a project nested in its directory, and `node_modules`, are left out. A changed scanned file is a miss, and so is a changed or added `.ash.yaml` in the project. |
| `!{projectRoot}/.ash/ash_output/**/*` | ASH's own output never counts, so a scan does not change the key of the result it stores. |
| `{ "runtime": "ash --version" }` | Nx runs the command and hashes what it prints. A different ASH version is a miss. |
| `{ "runtime": "date -u +%F" }` | The UTC date. A cached result expires at midnight UTC. |

A hit means the same sources, the same ASH config, the same ASH version, and the same day.

The date is there because a scan's result depends on advisory data that changes without the
sources changing. A project that nothing touches is scanned again on the first run of each
UTC day.

A failed scan is never cached. Nx stores only a task that succeeded, so a project with findings
is scanned again on every run, and only a passing result is reused.

The version input is the release number that ASH prints:

<!-- doctest: run -->
```bash
ash --version
```

<!-- doctest: output -->
```text
awslabs/automated-security-helper v3.8.0
```

An install from `main` prints the number of the latest release, so a move between that release
and `main` does not change this input; see [Install from main](../install.md#install-from-main).

Nx hashes what `inputs` names, so these things can change a scan without changing the hash:

- An environment variable, such as `ASH_OFFLINE`. Add an input like `{ "env": "ASH_OFFLINE" }`
  to include its value.
- A file outside the project, such as a config that you pass to `ash scan`. Add an entry that
  starts with `{workspaceRoot}/`.
- A file in a project nested in this project's directory, or under `node_modules`. ASH keeps
  both in its scan set, and `{projectRoot}/**/*` leaves both out. Opt in only a project whose directory holds
  no other project, or write `{workspaceRoot}/<the project's path>/**/*` in place of
  `{projectRoot}/**/*`, which takes in the nested projects' files.
- A file that `.gitignore` or `.nxignore` lists, which Nx leaves out of every file set. ASH
  reads `.gitignore` and `.ignore` files, not `.nxignore`. It leaves the files that `.gitignore`
  lists out of the file list that several of its scanners read, except `*.template.json`
  files, which it keeps, and the other scanners read the directory themselves.
  [Coverage](../../reference/coverage.md#what-decides-the-files) lists which files each
  scanner reads. A file that only `.nxignore` lists is scanned like any other, so keep
  scanned files out of `.nxignore`. For a file that matters, such as a `.env` file, add
  `{ "fileset": "{projectRoot}/.env", "includeIgnored": true }`.
- A scanner tool that ASH finds on the `PATH` instead of in its own bin directory, such as a
  system `trivy`. `ash --version` does not report its version. Add a runtime input such as
  `{ "runtime": "trivy --version" }` for each one.

Nx keeps its local cache outside the workspace, in `~/.nx` under the home directory of the
user that runs it, unless `cacheDirectory` in `nx.json` or the `NX_CACHE_DIRECTORY` variable
names another place. A CI job that starts on a clean machine starts with an empty cache, so
every run is a miss until you keep that directory between runs with your CI system's cache.
Nx can also share entries between machines through a remote cache, such as Nx Cloud; nothing
on this page needs one.

Nx replays the entry it finds for a hash and does not run ASH again, so a gate that reads a
cache trusts everything that wrote to it. Restore the cache in a gate job only from runs you
trust, such as runs on protected branches. Where a job that runs a pull request's code can
write that cache, run the main-branch and scheduled scans as
`npx nx run-many -t ash-scan --output-style=static --skip-nx-cache`, which reruns the scan
even when the cache holds a result.

A cache entry holds the whole output directory, including each scanner's raw output under
`scanners/`, which ASH does not mask, so a secret that a scanner found is in the entry in
full. Before you share entries through a remote cache, narrow `outputs` to the `reports`
directory and `ash_aggregated_results.json`, the two parts that the GitLab CI and GitHub
Actions pages upload.

## Run it in CI {#ci}

Install the workspace's packages in the job first (`npm ci`, or your package manager's
equivalent), so that `npx nx` runs the Nx that the workspace pins. Two commands then run the
target. In a pull request or merge request pipeline, run the projects that a change reaches:

```text
npx nx affected -t ash-scan --output-style=static
```

On the main branch and on a schedule, run every project:

```text
npx nx run-many -t ash-scan --output-style=static
```

`nx affected` skips a project that a change does not touch, so it never rescans one for new
advisories. `nx run-many` runs every project, and the date input makes a cached pass from an
earlier day run again. In Nx 24, `nx affected` selects a task when a changed file is one of
its inputs, so a change in `libs/shared` runs only `shared:ash-scan`. Nx 23 and earlier select
by project, so a change also runs the target of every project that depends on the changed one,
and a workspace that `nx migrate` moved to Nx 24 keeps that selection while `nx.json` sets
`affected.legacy` to `true`. The variable `NX_LEGACY_AFFECTED` sets it for one run. A change to
the package manager's lock file selects every task by default.

By default Nx in CI prints the full output of a failed task and collapses every other task to
one line, so the log of a passing scan would hold none of ASH's output. The `static` output
style, which both commands ask for, prints every task's output. A task that Nx answers from
the cache is marked `[local cache]` after its name, and the log shows the earlier run's ASH
output under it, so a cached pass is never mistaken for a fresh scan.

`nx affected` compares a base commit with the files in the working tree, or with a head
commit if you give one, so the clone must contain the base commit. Give Nx the two commits with
`npx nx affected -t ash-scan --base=<base> --head=<head>`, or set `NX_BASE` and `NX_HEAD`.
With neither, Nx compares with `defaultBase`.

- GitLab CI: set `GIT_DEPTH: "0"` on the job, since GitLab clones 20 commits by default. In a
  merge request pipeline, set `NX_BASE` to `CI_MERGE_REQUEST_DIFF_BASE_SHA` and `NX_HEAD` to
  `CI_COMMIT_SHA`. [GitLab CI](gitlab-ci.md) shows how to install ASH in the job, keep the
  reports, and limit a job to merge request pipelines.
- GitHub Actions: check out with `fetch-depth: 0`. Without the full history, there is no base
  commit to compare against. Pass the pull request's base and head commits as above.
  [GitHub Actions](github-actions.md) shows how to install ASH in a workflow and upload the
  reports.
- Other CI systems: make the clone reach the base commit, and give Nx the two commits the same
  way. [Other CI systems](other-ci.md) covers the install, the gate, and the artifacts for
  Jenkins, CodeBuild, Azure Pipelines, and CircleCI.

## Exit codes {#exit-codes}

Nx exits 1 when a task fails, so a failed scan fails the pipeline step. ASH's own exit code is
not passed on: it is, for example, 2 for actionable findings, 1 for a scan that did not
complete, 3 for a config that ASH cannot use, and 5 for a command line that ASH refused, as
the [exit codes](../../reference/exit-codes.md) page lists.
The code is in the failed task's output, in ASH's verdict line, such as
`ERROR (2) Exiting due to 1 actionable findings found in ASH scan`. Nx prints a failed task's
output whether or not you ask for the static style, and it ends the run with `Failed tasks:`
and the failed projects.

## Reports {#reports}

Each project writes its reports to `.ash/ash_output/reports/` in its own directory, with
`ash_aggregated_results.json` beside them. The `outputs` entry is why a cache hit has them
too: Nx restores the directory, `ash.sarif` and `ash.junit.xml` included, so a job that hits
the cache has the same files as one that ran the scan. Upload each project's `reports`
directory the way [GitLab CI](gitlab-ci.md), [GitHub Actions](github-actions.md), and
[Other CI systems](other-ci.md) upload one. On GitHub Actions, give each project's SARIF
upload its own `category`, such as `ash-api`, because GitHub replaces earlier results of the
same tool and category. [Export reports](../export-reports.md) lists the formats.
