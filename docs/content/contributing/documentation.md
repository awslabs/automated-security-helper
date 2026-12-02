# Test the documentation

Every command, config file, environment variable, link, and page in these docs is
checked against the code. A docs change that names an option ASH does not have, a
config key ASH ignores, or a page that no longer exists fails CI. This page explains
how the checks decide what a code block is, how to mark a block that cannot be checked
the usual way, how to run the checks yourself, and what each failure means.

There are three layers:

- Static checks, in the `lint` job. They read every Markdown file in the repository
  and compare it with the code: the CLI, the config models, the environment variables
  ASH reads, the navigation, and the link targets. They also check the docs URLs and
  paths that ASH's own source names. They run in about ten seconds.
- The docs-example runner, in the `docs-examples` job. It runs every runnable
  shell and Python block, one session at a time, and fails when a block exits with the
  wrong code. It also measures which of ASH's features the passing blocks reach (see
  [Feature coverage of the examples](#feature-coverage-of-the-examples)).
- The site build, in the `build-docs` job. It runs `mkdocs build --strict` with link
  and anchor validation, then publishes the site as versions to a throwaway branch with
  the network blocked, and checks what readers of each version would see (see
  [Versioned docs](#versioned-docs)).

All three jobs are in the Unified CI workflow and run on every pull request and merge
queue entry. The `required-checks` gate depends on each of them, so a failure in any
layer blocks the merge. The "Docs Deploy" workflow, `ash-repo-docs.yml`, only publishes
the site, after a push to `main` and when someone runs it by hand on a release tag.

## How blocks are classified

A fenced code block is checked according to its language. A fence with no language is
an error, because a command in it would escape every check. Use `text` for output
samples.

| Language | Unmarked, it is | Checked |
|----------|-----------------|---------|
| `bash`, `sh`, `shell`, `console` | `run` | executed by the runner; every `ash` line parsed |
| `zsh`, `fish`, `powershell`, `pwsh`, `ps1`, `cmd`, `bat` | an error | rewrite it as a `bash` or `console` block that runs, or in prose: a new `illustrative` marker is refused (see [The illustrative ratchet](#the-illustrative-ratchet)) |
| `yaml`, `yml`, `json`, `jsonc`, `toml` | `config kind=ash` | parsed, and validated as an ASH config |
| `python`, `py` | `run` | executed by the runner; must parse; imports must resolve |
| `dockerfile` | not executed | `ash` in `RUN`, `CMD`, and `ENTRYPOINT` lines parsed |
| `groovy` | an error | must be marked `config kind=jenkinsfile` (see [CI pipelines](#ci-pipelines)); `ash` in its `sh` steps parsed |
| `jenkinsfile`, `Jenkinsfile` | an error, marked or not | nothing; fence a Jenkinsfile as `groovy` |
| anything else (`text`, `mermaid`, `diff`, ...) | not executed | nothing |

In a `console` block, only the lines that start with a `$` prompt (and their
continuation lines) are commands. Everything else is output.

## Markers

A marker is an HTML comment on the line directly above the opening fence. It does not
render on the site.

````markdown
<!-- doctest: illustrative reason="needs Docker" -->
```bash
ash --mode container --source-dir .
```
````

A blank line between the marker and the fence is an error, as is a marker with no
block after it, so a marker cannot end up governing a different block after an edit.
Values with spaces go in double quotes. Unknown modes and keys are errors.

### Shell and Python blocks

`run` is the default. Use the marker only to change how the block runs.

| Marker | Meaning |
|--------|---------|
| `<!-- doctest: run expect-exit=2 -->` | the block must exit with code 2 |
| `<!-- doctest: run expect-exit=nonzero -->` | the block must fail, with a code other than 126 or 127 (a command not executable or not found) |
| `<!-- doctest: run expect-exit=any -->` | the exit code is not checked, so an [output sample](#output-samples) must directly follow the block |
| `<!-- doctest: run timeout=300 -->` | allow 300 seconds instead of 60 |
| `<!-- doctest: run env="ASH_OFFLINE=YES,LANG=C" -->` | set these variables for this block only |
| `<!-- doctest: run fixture=empty -->` | start a new session in another fixture project |
| `<!-- doctest: run fresh -->` | start a new session in the default fixture |
| `<!-- doctest: run needs=network fresh -->` | run the block in the lane that provides the network, in a new session (see [Capabilities and lanes](#capabilities-and-lanes)) |
| `<!-- doctest: illustrative reason="needs AWS credentials" -->` | do not run the block; the marker is closed to new blocks (see [The illustrative ratchet](#the-illustrative-ratchet)) |

A new `illustrative` marker is refused: write the example so that it runs, or as prose.
The markers that remain need a reason a reader would accept, such as "needs Docker",
"installs from the network", "needs AWS credentials", "Windows only", or "runs in CI".
"TODO", "TBD", and "n/a" are rejected, and so is a reason that names no cause, such as
"example" or "illustrative example only". An illustrative block is still checked
statically: its `ash` lines must parse, and a Python block must still parse and import.

The runner treats a page as one session, the way a reader follows a tutorial, until a
block starts another with `fresh`, a `fixture=`, or a lane of its own:

- Blocks run in order, in one copy of a fixture project. The default fixture is
  `sample-project`, a small git repository with a hardcoded password that
  detect-secrets reports without network access. Fixtures live in
  [`tests/test_data/docs_fixtures`](https://github.com/awslabs/automated-security-helper/tree/main/tests/test_data/docs_fixtures).
- Files, the working directory, and shell variables carry from one shell block to the
  next. Shell blocks run under `set -e`, so a block stops at its first failing command.
- A Python block runs in a fresh interpreter in the session's directory and
  environment, with that directory on its import path. It cannot change the session,
  except through `save-as` (below).
- `HOME` is private to the session, `ash` is the one in the project's virtual
  environment, and downloads fail at once: every proxy variable points at a port that
  refuses connections, and uv, pip, and npm run offline. A block that needs the network
  does not run in this session: mark it `needs=network` for the lane that has the
  network (see [Capabilities and lanes](#capabilities-and-lanes), which says when a
  lane runs), show the command in prose, or point the block at a fixture that works
  offline. This is not a sandbox: a program that ignores the proxy variables can still
  connect, and blocks run as you, so run the examples only on docs you trust.
- A block leaves nothing running. When the block's own process exits (its shell, or the
  interpreter of a Python block), the runner kills whatever still runs in that process's
  group and fails the block, naming each process by its pid and command. A block that
  starts a process in the background waits for it, or stops it and waits for it to end.
  A process that leaves the group, such as a daemon that detaches into a session of its
  own, is not seen.

This block runs in CI. The default fixture has one finding, so the scan exits with 2:

<!-- doctest: run expect-exit=2 -->
```bash
ash --source-dir . --scanners detect-secrets --offline --no-progress
```

### Capabilities and lanes

Blocks run in the offline session described above. A block that needs something that
session lacks says so with `needs=`, a comma-separated list of capabilities, and runs in
the lane that provides them. A lane is one environment the examples run in, which is one
leg of a CI workflow.

| Capability | Lane | What the lane provides |
|------------|------|------------------------|
| none | `docs-examples` | the offline session described above |
| `aws-local` | `docs-examples` | a local AWS endpoint, with fake credentials |
| `network` | `docs-examples-online` | the same session, with the network |
| `container` | `docs-examples-container` | a container engine, and the ASH image built from the checkout |
| `secret:SNYK_TOKEN` | `docs-examples-secrets` | the Snyk token, on events of the base repository only |
| `os:windows` | `docs-examples-windows` | Windows, with `pwsh` |
| `os:macos` | `docs-examples-macos` | macOS |
| `nix` | `docs-examples-nix` | the Nix setup of the `validate-nix` action |

The tables are `DOC_CAPABILITIES` and `DOC_LANES` in `scripts/docs_checks.py`, and they
are closed: a name that is not in them is a `markers` finding.

A block's lane follows from what it names:

- A block with no `needs=` runs in `docs-examples`.
- A block that names capabilities runs in the smallest lane that provides all of them,
  the one that provides the fewest in all. Every lane except `docs-examples` provides
  `network`, so `needs=network` runs in the online lane and not in a lane that carries
  more, and `needs=os:macos,network` runs in the macOS lane.
- A set that no lane provides, such as `needs=container,os:windows`, is refused. Split
  the block into blocks that each need what one lane provides.

A session runs in one lane. Files, the working directory, and variables carry from block
to block, and a lane is an environment of its own, so a block that runs in another lane
than the block before it starts a new session with `fresh`. The `markers` check reports
the line of one that does not. The runner starts the new session anyway, so a page that
forgets `fresh` is reported and still never runs a block in another lane's session. A new
session holds only the runner's environment: a variable set before the change is empty
after it, and the `session` check reports a block that reads one.

````markdown
<!-- doctest: run needs=network fresh -->
```bash
echo "runs in the online lane, in a session of its own"
```
````

One run covers one lane. Name it with `ASH_DOCS_LANE`, or with `pytest --docs-lane=<lane>`,
which wins when both are set. With neither, the run is `docs-examples`, the lane of the
required job. A name that is not registered stops the run and lists the ones that are.
The examples test makes one case of each session of the lane, named
`<page>#session-<n>`, so the sessions of a long page can run in parallel and a failure
names its session. A lane also names the commands its sessions need on `PATH` (the
`commands` of its entry). The run checks them once, before its first session, and stops
naming the ones that are missing.

A workflow runs a lane when a job runs `tests/integration/docs` and names the lane in
`ASH_DOCS_LANE`, set in the `env:` of the job or of one of its steps, as the lane's name
or as `${{ matrix.<key> }}` for one key of the job's matrix. A job that runs the examples
and names no lane is a leg of `docs-examples`, as the `docs-examples` job of the Unified
CI workflow is. `tests/unit/docs/test_docs_lanes.py` reads every workflow under
`.github/workflows`. It fails when a capability has no lane, when a leg names a lane that
is not registered, and when a leg's lane is set where the test cannot read it: for the
whole workflow, or in a command line.

Every lane is registered, and only `docs-examples` has a leg. A lane with no leg is
inactive: nothing starts it, so the corpus census (`tests/unit/test_docs_corpus_census.py`)
counts its blocks as unrun, and converting an `illustrative` block into one that needs an
inactive lane fails the census until the lane has a leg. The change that adds a lane's
leg adds the lane's environment and its first blocks with it. Until then a session in
any lane is built as the offline session described above.

### The illustrative ratchet

The `illustrative` blocks only get fewer, and a new marker is refused. The ones that
existed when the ratchet was added are listed in
[`docs/illustrative-seed`](https://github.com/awslabs/automated-security-helper/tree/main/docs/illustrative-seed),
one file for each page, and that list only shrinks. Two other markers keep a block out of
the runs in the same way, so the list counts them too: `runner=none`, which keeps a CI
pipeline from its runner, and a bare `save-as=` on a shell or Python block, which saves
the block and never runs it (write `run save-as=` to save it and run it). A file is
named by its page's path written as `urllib.parse.quote(path, safe="")` writes it, then
`.tsv`: every `/` is `%2F` and every `%` is `%25`, so the page
`docs/content/how-to/install.md` is listed in `docs%2Fcontent%2Fhow-to%2Finstall.md.tsv`,
and its template, `install.md.template`, in a file of its own. A line is the page's path,
a tab, and the marker's reason with its words one space apart; the line of a `runner=none`
marker has `runner=none: ` before the reason, and that of a bare `save-as=` marker is
`save-as=<path>`. Each marker that sits directly above a block has one line. A marker
shown inside an example fence, like the one under [Markers](#markers), or in a table cell
governs no block and has none.

Two checks hold the list to that:

- `markers`, in the `lint` job, fails on an `illustrative` marker that has no line, and
  on a line that no marker on its page matches. A commit that converts a block deletes
  the marker and its line together.
- The `snapshot-trailers` job runs
  [`.github/scripts/check-illustrative-ratchet.py`](https://github.com/awslabs/automated-security-helper/blob/main/.github/scripts/check-illustrative-ratchet.py),
  which fails on any line the list did not have where your branch left `main`. That
  catches the line added to cover a new marker, which the first check cannot, and it
  also fails a reworded reason, a second copy of a line, and a line moved to another
  page. It fails too when a seed is gone, where your branch left `main` (what deleting
  the last page's file does without the `.gitkeep` of step 3) or at your branch's head
  (what deleting `docs/illustrative-seed`, or the command file named below, does; that
  file stays, empty, when no line is left in it). A page
  that moves takes its lines with it only when you move them: do it in a pull request of
  its own that changes nothing else in the page, because git pairs a moved page with its
  old path from 50% similarity, and a page moved and rewritten at once reads as new
  lines. Rename the page's seed file to the new page's name, and write the new path in
  each of its lines; `markers` fails on both until you do.

A block that cannot run yet is no reason to add a marker. To convert one:

1. Delete the marker above the block. A shell or Python block then runs as `run`, like
   its neighbors, and a pipeline marked `runner=none` goes to its CI runner. A block
   saved with `save-as=` alone is only saved, so write `run save-as=` on it. A block in
   a language the runner has no interpreter for (`zsh`, `fish`, PowerShell) still cannot
   run: rewrite it as `bash` or `console`, or in prose.
2. Change what kept it from running: point it at a fixture, add `expect-exit`, make the
   command work offline, or replace it with one that does. An example that cannot run
   in the docs job at all is written in prose instead of a block.
3. Delete the block's line from the page's file in `docs/illustrative-seed`, and the
   file itself once it has no line left. Keep `docs/illustrative-seed/.gitkeep`: git
   keeps no empty directory, so without it the last file takes the directory with it, the
   `markers` check stops holding the pages to a seed, and the ratchet job has nothing to
   compare later changes with.
4. Run the page and the static checks, as under
   [Run the checks locally](#run-the-checks-locally).

Fencing a block as `text` takes it out of the runs with no marker, so the same list has
a second part. A block in a language nothing runs that shows a command fails `markers`
unless it is the output sample of the block above it, or sits in a record of a past
release (`CHANGELOG.md` and the notes under `.github/release-notes/`), or is listed in
[`scripts/docs_unexecuted_commands_seed.tsv`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/docs_unexecuted_commands_seed.tsv).
A line shows a command when it follows a `$` prompt, or starts with `ash` (or another
name of ASH), a container runtime (`docker`, `podman`, `finch`, `nerdctl`), `uv`, `uvx`,
`pip`, `git` or `aws`, after an optional `%`, `PS>` or `C:\>` prompt, environment
assignments and a wrapper such as `sudo`. That file holds a line for each such block as
it was when the check was added: the page's path, a tab, and the block's first command.
It only shrinks too. Fence the block as `bash` so the runner executes it, or as
`console` when it shows `$` prompts with their output, or mark it `output`, or write the
command in prose, and delete its line.

On a page that a generator writes, the check leaves out the usage lines and reads every
other block. A page is one when `REFERENCE_PAGES` in the freshness test lists it and the
banner that opens it names the generator listed for it, as
[Add a generated reference page](#add-a-generated-reference-page) describes. The
freshness test holds the page's text to that generator's output, and a usage line is
the program, the command's path, `[OPTIONS]` and a placeholder for each argument, as
in `ash config get [OPTIONS] [config_path]`. It is no command the page tells a reader to
run, so the usage line of a new command in the CLI reference needs no line in the seed.
A block with values or flags is read like any block, because a person wrote it: the
examples in a command's help text come out as `text` blocks of the CLI reference, so
the seed lists each of them. A new example in a help text would be a new line the seed
refuses, so show it where it runs: in a `bash` block of a how-to page, or have the
generator fence the `Examples:` block of a help text as `bash`. A banner alone is not
enough: the getting-started pages open with one, but a person writes their blocks in a
journey file, so they are read like any other page, and so is a page that copies a
banner.

### Output samples

A `text` block marked `output` directly after a block the runner runs is a sample of
that block's output. Prose may sit between the two:

````markdown
```bash
ls .ash/ash_output/reports
```

The scan wrote one report:

<!-- doctest: output -->
```text
ash.sarif
```
````

The runner compares the sample with what the block printed, stdout and stderr
together, whatever exit code the block expects. The CLI check does not read the
sample's `ash` lines as commands. Both texts are normalized first:

- ANSI escape codes are removed, and Rich's box-drawing characters become spaces, so a
  table row reads as its cells;
- durations (`46ms`, `1.23s`, `3 seconds`), clock times (`0:00:03`), and timestamps
  (`2026-10-11T12:00:01Z`) become `<time>`;
- the session's project directory reads as `.`, with the paths under it relative, and
  its `HOME` as `~`;
- each run of whitespace becomes one space, and blank lines are dropped.

Then every line of the sample, other than a line that is only `...`, must appear in a
line of the output, in order, starting and ending at word boundaries. `...` inside a
line stands for any text there, so `detect-secrets ... PASSED` matches a table row. The
output is rendered 100 columns wide, the way Rich lays out a table in the runner.

A block marked `output` anywhere else is an error: as the first block on a page, after
an `illustrative` block, after a block that is only saved, after a config block, or
after another sample. Nothing printed it there, so the marker would only hide its `ash`
lines from the CLI check. `tests/unit/test_docs_corpus_census.py` counts the samples the
runner compares, so a sample it stops comparing fails the unit suite.

### Config blocks

An unmarked config block must be a complete ASH config. Mark any other file with its
kind.

| Marker | The block is |
|--------|--------------|
| `<!-- doctest: config kind=ash-fragment at=scanners.bandit -->` | the value of one key of an ASH config |
| `<!-- doctest: config kind=pyproject -->` | a `pyproject.toml` whose `[tool.ash]` table is an ASH config |
| `<!-- doctest: config kind=ash-invalid reason="severity is uppercase" -->` | a config ASH must reject |
| `<!-- doctest: config kind=github-actions -->` | a GitHub Actions workflow |
| `<!-- doctest: config kind=gitlab-ci -->` | a GitLab CI file |
| `<!-- doctest: config kind=buildspec -->` | an AWS CodeBuild buildspec |
| `<!-- doctest: config kind=azure-pipelines -->` | an Azure Pipelines file |
| `<!-- doctest: config kind=jenkins -->` | a YAML Jenkins definition |
| `<!-- doctest: config kind=jenkinsfile -->` | a declarative `Jenkinsfile`, on a `groovy` block |
| `<!-- doctest: config kind=circleci -->` | a CircleCI `config.yml` |
| `<!-- doctest: config kind=docker-compose -->` | a Compose file |
| `<!-- doctest: config kind=pre-commit -->` | a `.pre-commit-config.yaml` |
| `<!-- doctest: config kind=mcp-client -->` | an MCP client configuration |
| `<!-- doctest: config kind=ash-output model=automated_security_helper.models.asharp_model.AshAggregatedResults.scanner_results -->` | part of a file ASH writes; `model=` names its output model as `<module>.<Model>`, then any fields below it |
| `<!-- doctest: config kind=mcp-response of=mcp.run_ash_scan -->` | an example of an MCP tool's response, in a `json` block or a `text` block with placeholders |
| `<!-- doctest: config kind=other reason="an IAM policy" -->` | any other file |

Every kind must parse in its language. ASH configs are read with ASH's own reader and
validated by its models, which refuse an option a plugin does not declare. Any key ASH
would accept and never read is an error too: a scan ignores an unknown top-level key, so
a reader who copied one would see it do nothing. Commands in the `run`, `command`,
`script`, and `commands` keys of CI files, in the `sh` steps of a Jenkinsfile, and the
command of an MCP server entry, get the same checks as a shell block. A `pre-commit`
block must use hook IDs that
[`.pre-commit-hooks.yaml`](https://github.com/awslabs/automated-security-helper/blob/main/.pre-commit-hooks.yaml)
defines. An `mcp-response` example must be one response the tool named by `of` returns:
every key it shows, nested ones included where the code spells the value out, must be a
key of one dict the tool's return statements build. A key written as a placeholder,
such as `"<scanner_name>"`, stands for any key.

An `ash-output` block is validated against the model `model=` names, which must be one
of ASH's own. Every key the block shows must be a field the model declares, even where
the model accepts extra keys, because a renamed key in a sample is a key ASH does not
write. SARIF's property bags are the exception: they take any key.

### Saving a block as a file

A tutorial often shows a file and then a command that uses it. With `save-as=<path>`,
the runner writes the block, exactly as shown, to that path in the page's project
before the blocks after it run. Missing directories are created. `save-as` works on
any block: Python, shell, config, Dockerfile, or text.

````markdown
<!-- doctest: save-as=my_plugins/greeting.py -->
```python
def hello():
    return "hi"
```

```python
from my_plugins.greeting import hello

print(hello())
```
````

| Marker | What the runner does |
|--------|----------------------|
| `<!-- doctest: save-as=my_plugins/greeting.py -->` | saves the block and does not run it |
| `<!-- doctest: run save-as=tools/check.py -->` | saves the block, then runs it; a Python block runs from the saved file, so `__file__` is that path |
| `<!-- doctest: config kind=github-actions save-as=.github/workflows/ash.yml -->` | saves the block, which is still validated as its kind |
| `<!-- doctest: save-as=.ash.yaml -->` on a YAML block | saves the block, which is still validated as a complete ASH config |

The path is relative to the root of the page's fixture project, whatever directory
earlier blocks changed to. An absolute path, a path containing `..`, and a path that
goes through a symbolic link are refused, and the block fails; the static check
reports the first two before CI runs. A marker without a mode may carry nothing but
`save-as`. An `illustrative` block is never run or saved, so `illustrative` with
`save-as` is an error. A shell or Python block saved with no mode is never run either,
so the illustrative ratchet counts it like an `illustrative` block and refuses a new one
(see [The illustrative ratchet](#the-illustrative-ratchet)): write `run save-as=<path>`
to save the block and run it.

The python check knows which modules a page saves. `save-as=my_plugins/scanner.py`
makes `my_plugins` and `my_plugins.scanner` importable by every Python block of the
page, a name imported from a saved module must be defined in it, and a relative
import in a saved package resolves within that package.

### CI pipelines

A block of kind `github-actions`, `gitlab-ci`, `buildspec`, `jenkinsfile`, or `circleci`
is a pipeline, which the Docs CI Runners workflow runs under its CI system's own runner
(see [Run the CI examples with their runners](#run-the-ci-examples-with-their-runners)).
Its marker says how:

| Marker | The block is |
|--------|--------------|
| `<!-- doctest: config kind=github-actions -->` | a complete pipeline; its runner runs it, and ASH must exit 2 in it |
| `<!-- doctest: config kind=github-actions save-as=.github/workflows/ash.yml -->` | a complete pipeline that later blocks on the page may extend; it still runs on its own |
| `<!-- doctest: config kind=github-actions extends=.github/workflows/ash.yml -->` | a fragment, run merged into the pipeline that the nearest block above it saved at that path |
| `<!-- doctest: config kind=gitlab-ci extends=.gitlab-ci.yml event=merge_request -->` | a pipeline run for the event it names |
| `<!-- doctest: config kind=circleci runner=none reason="uses a private orb" -->` | a pipeline no runner runs; the static checks still read it |

The keys follow these rules:

- `extends=` is valid on `github-actions` and `gitlab-ci` blocks, the kinds with a merge
  rule. It must name a block above it on the page, saved with `save-as=` at that path,
  of the same kind, and a fragment cannot also carry `save-as=`.
- `event=` takes `pull_request` or `push` on a `github-actions` block, and `push` or
  `merge_request` on a `gitlab-ci` block; the other kinds take no event. Without it, a
  GitHub workflow runs for `pull_request` when its `on:` lists that event, and for
  `push` otherwise, and a GitLab pipeline runs for `push`.
- `runner=` takes only `none`, and then needs a `reason=` that follows the
  `illustrative` rules. `reason=` goes with `runner=none` only. A `runner=none` block is
  listed in the illustrative seed like an `illustrative` block, so a new one is refused
  (see [The illustrative ratchet](#the-illustrative-ratchet)).
- `azure-pipelines` blocks and YAML `jenkins` blocks have no runner. They take none of
  these keys and get the static checks only.
- A `groovy` block must be marked `config kind=jenkinsfile`, with `runner=none` and a
  reason when no runner can run it. An unmarked `groovy` block, or one marked only with
  `save-as=`, is an error, so a Jenkinsfile cannot drop out of the runs. So is a block
  fenced `jenkinsfile` or `Jenkinsfile`, whatever its marker: fence it as `groovy`.

A fragment is merged into the pipeline it extends by its kind's rule:

- `gitlab-ci`: as GitLab merges an included file, with the fragment as the including
  file. Mappings merge at any depth and the fragment's value wins; anything else, such
  as a `script:` or `rules:` list, is replaced by the fragment's.
- `github-actions`, a mapping of jobs: the jobs are added to the saved workflow, and a
  job with the ID of a saved one replaces it whole.
- `github-actions`, a list of steps: a named step replaces the saved job's step with
  the same `name`, and an unnamed one the step that uses the same action, whatever its
  `@` ref. A step with no counterpart goes right before the next fragment step that
  replaces one, or right after the last replaced step.

The static checks merge each fragment the same way and report one that does not merge,
such as a list of steps none of which replaces a saved step, or one whose steps match
steps in more than one job. Whether a block scans only the changed files is read from
the pipeline, not the marker: an `ash` command with `--changed-files-only`, or a call
of `run-ash-security-scan.yml` with its `changed-files-only` input set to `true`.
`tests/unit/test_docs_ci_runner_census.py` compares the blocks each runner leg runs
with an exact list, and checks that every CI block is run by a leg, marked
`runner=none`, or of a kind with no runner, so a block that stops running fails the
unit suite.

### Option tables

A table that documents options, keys, or parameters carries a marker naming the section
it documents, on the line directly above its header row:

````markdown
<!-- doctest: options of=scanners.bandit -->
| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `confidence_level` | string | `all` | Lowest confidence bandit reports |
````

Every row's first code span must be a key of that section, and its Default cell must
state the default the code has. A column headed Defaults to, If not passed, If not set,
or If unset is a Default column too. Any other column whose header says it holds
defaults is an error, because nothing compares it.

A table without a marker is an error, so a new table cannot skip the check, when both
of these hold:

- its first header cell is Option, Key, Field, Setting, Argument, Param, Parameter, or
  Prop, or it has a column of defaults;
- most of its rows name a key: of the ASH config model, of an `ash` command, of an MCP
  tool, or of a section in the code tree (a Python function's parameters, a Terraform
  module's variables, an action's or workflow's inputs, the Dockerfile's build
  arguments, a CloudFormation template's parameters, or a TypeScript interface's
  properties). A name close to a key counts, so a table of misspelled keys still needs
  its marker.

A table of other things, such as a list of defenses that are on or off by default,
needs no marker. A table headed Variable or Environment variable whose rows are mostly
upper-case names is checked as environment variables instead: each name must be one ASH
reads, and each Default cell must say what the
[environment variable reference](../reference/environment-variables.md) says.

A row can name several keys when its first cell is only a list of code spans
(`` `quiet`, `simple`, and `debug` ``). Its Default cell then holds one value for all of
them, or one code span per key in the same order (`` `False`, `"origin/main"` ``). A
key written with a value (`` `--build-target ci` ``) is checked as the key alone.

Add `complete` to the marker when the table lists every key of its section, as in
`<!-- doctest: options of=scanners complete -->` above a table of every scanner ASH
ships. Each key of the section that no row names is then an error. `--help`, a hidden option, and the options ASH reads from every
scanner need no row.

| `of=` | The rows are |
|-------|--------------|
| `scanners.bandit`, `reporters.sarif`, `converters.archive` | that plugin's options (the same as adding `.options`) |
| `scanners.*` | the keys every scanner entry has (`name`, `enabled`, `options`) |
| `scanners`, `reporters`, `converters` | the plugins of that section, by name, built-in and alpha ones; a column headed Enabled by default, On by default or On once loaded is compared with each plugin's `enabled` default, and on `scanners` a column headed Loads by default is compared with the scanner manifest's `default_enabled` |
| `config` | the top-level keys of an ASH config |
| `global_settings`, `sandbox`, `global_settings.suppressions`, ... | the keys under that config path; a path through a list means one item of it |
| `workspace-policy`, `workspace-policy.workspace`, ... | keys of the workspace policy file |
| `cli`, `cli.scan`, `cli.config.get`, ... | the options and arguments of that `ash` command |
| `mcp.run_ash_scan`, ... | the parameters of that MCP tool, from the input schema the server lists |
| `python.automated_security_helper.interactions.run_ash_scan.run_ash_scan` | the parameters of a Python function, a class's `__init__` (`python.<module>.<Class>`) or a method (`python.<module>.<Class>.<method>`), read from the source without importing it |
| `dockerfile` | the build arguments of the shipped `Dockerfile`, with the defaults its `ARG` lines give |
| `cloudformation:deploy/cdk/templates` | the Parameters of one CloudFormation template, or of every template in a directory |
| `github-inputs:.github/workflows/run-ash-security-scan.yml` | the inputs of a GitHub Action (its `action.yml` or the directory holding one) or of a workflow (`workflow_call` and `workflow_dispatch`) |
| `typescript:deploy/cdk-constructs/src/ash-scan-step.ts:ASHScanStepProps` | the properties of a TypeScript interface; one without `?` is required, and the default is its JSDoc `@default` (an `@default - words` default is prose and is not compared) |
| `terraform:deploy/terraform/modules/fargate` | the variables of a Terraform module: every `variable` block in the directory's `.tf` files; one without a default is required, and one whose default is not a literal has no default to compare |

Python, Dockerfile, CloudFormation, GitHub, TypeScript, and Terraform sections are read from the code tree, the
checkout of the installed ASH (see [Check docs against another checkout's
code](#check-docs-against-another-checkouts-code)).

A Default cell is one of:

- a value in one code span, read as YAML: `` `true` ``, `` `1800` ``, `` `[]` ``,
  `` `null` ``, `` `ash-scan` ``, or `` `">=1.7.0,<2.0.0"` `` for a string that YAML would
  read as something else. A path under the repository or home directory starts
  `<repository>/` or `~/`;
- ``from `ENV_NAME`, else `VALUE` `` (one or more `from` parts) for a default ASH reads
  from the environment; `VALUE` is the default when the variable is unset;
- `` `VALUE` on Linux and macOS; `VALUE` on Windows `` for a default that depends on the
  platform;
- one of the phrases `required`, `see the section` (the key is a nested section),
  `computed at run time`, or `depends on the platform`, and for `ash` options `off`,
  `on`, or `not set`. `empty` means an empty string or list. A phrase may be set in
  emphasis (`*required*`).

A bare word such as `true` or `None` is read the same way; anything else is reported.

Defaults of a `python.` section are read as Python, not YAML: write `` `None` ``,
`` `False` ``, `` `"low"` ``, or `` `ExecutionStrategy.PARALLEL` ``. A literal is compared
by value and anything else by its source text, and a string may also be written without
quotes (`` `t3.medium` ``). Dockerfile, CloudFormation, GitHub, and TypeScript defaults
are compared as written, so `` `NO` `` is the string NO, not false. A default that is a
member of an enum or class may be written by the member alone: `` `PIP` `` for
`ASHInstallMode.PIP`, `` `PARALLEL` `` for `ExecutionStrategy.PARALLEL`.

### Commands, options, and variables in prose

An inline code span that starts with `ash`, or with a wrapper that runs it (`uvx`,
`pipx run`, `uv run`, `docker run`), is checked like a command. A span that is only an
option must be an option of some `ash` command, so write another program's option with
the program: `pytest --run-integration`, not the bare option. On a generated reference
page, a row a plugin's code wrote names the program even for an option ASH also has,
because there a bare `--config` could be either. That covers the rows of a plugin's
options table and the environment variables whose purpose is quoted from a plugin
module. Write `zizmor --config`, and `ash --config` for ASH's own.

Every `ASH_*` name anywhere on a page must be a variable ASH reads. So must every name
in the first column of a table headed "Variable" or "Environment variable". Write a
family as `ASH_MCP_*`; at least one variable ASH reads must start with the prefix.

An inline code span that is a dotted config path starting with a top-level config key
(`scanners.bandit.options.severity_threshold`, `global_settings.suppressions`,
`sandbox.mode`, also with a value after it, as in `scanners.bandit.enabled=false`) must
resolve in ASH's config models, alpha plugins included when this ASH has them. Use
`*` or `<name>` for a plugin name that is not fixed: `scanners.<name>.enabled`.

Two more kinds of name are accepted. A build argument, declared with `ARG` in the
Dockerfile ASH ships or passed by ASH as `--build-arg NAME=...` (as it passes the
image name to a custom Containerfile), is documented like any variable. A variable
only the test suite reads or CI sets (in `tests/`, or in an `env:` block under
`.github/`) is accepted on contributor pages (the pages under
`docs/content/contributing/`, the repository's `CONTRIBUTING.md`, and its
`DEVELOPMENT.md`) and reported anywhere else, because a user cannot use it. Running
the checks with `scripts/verify_docs_freshness.py --verbose` prints which of these
sets each accepted name matched.

One kind of read is not in the read set: a config value that starts with a reference
such as `${NAME:default}` or `${NAME}`, which ASH's config loader replaces with the
environment variable for any name its rule allows (every `ASH_*` name, and three AWS
ones). When the variable is not set, `${NAME:default}` becomes `default`, and a scan
refuses a config whose `${NAME}` has no default, with exit 3. A name that one of the
page's ASH config blocks references either way counts as read everywhere on the page,
so the page can set the variable its own config uses.

### File and scanner names

An inline code span that names a file `ash.<name>`, alone or at the end of a path, or
`reports/<name>`, must name a file ASH writes. That is the report of a registered
reporter (`ash.<extension>`), a file a reporter's code writes beside its report (the S3
reporter's `reports/s3-report.json`), a file name a reporter's options default to, a
file name held by a constant in ASH's package whose name says it is one (ending in
`_FILE`, `_FILES`, `_FILENAME`, and the like), or a file the repository ships
(`Formula/ash.rb`). The report of a reporter a Python block on the
same page declares counts on that page. So does the report of a plugin package in this
repository, such as the example plugin package, on a page in the package's project
directory or a page that names the package. A placeholder, as in
`reports/ash.<extension>`, is not checked.

In a table, every item of a column headed Scanner, Scanners, Built-in scanners,
Alpha plugins, or Alpha scanners must be one scanner ASH ships, built in or an
alpha plugin as the header says. A note in parentheses after a name is ignored. Any other item of several
words is an error, because nothing can check it: write
`semgrep, opengrep (as far as their rules cover the language)`, and put longer notes in
another column.

### Links and pages

- A relative link must reach an existing file, and its `#anchor` an existing heading
  or `id`. On site pages, anchors are computed the way mkdocs computes them; in files
  GitHub renders (`README.md`, `CONTRIBUTING.md`), the way GitHub does.
- A page under `docs/content` may only link to files under `docs/content`, because
  mkdocs cannot publish anything else. Link to other repository files with their
  GitHub URL, `https://github.com/awslabs/automated-security-helper/blob/main/<path>`;
  the path must exist.
- Every page is reachable from a `.nav.yml`, or matches a pattern in `not_in_nav` in
  `mkdocs.yml` with a comment saying why. A `.nav.yml` entry may be a page, a
  directory (which then uses its own `.nav.yml`, or lists everything in it), or a glob
  such as `docs/plugins/alpha/*.md`. The check runs awesome-nav's own resolver, so
  a glob means what it means in the build, including that it only picks up pages no
  other entry already took. A glob that matches nothing is an error. A glob with
  options is written `- glob: "<pattern>"` with at least one option beside it; on its
  own, `- glob: "<pattern>"` is a titled link to a page named by the pattern.
- When you move or rename a page, add the old path to
  [`docs/redirects.yml`](https://github.com/awslabs/automated-security-helper/blob/main/docs/redirects.yml).
  The site build writes a page at the old URL that forwards readers to the new one,
  keeping the `#anchor` they followed, so that anchor must exist on the new page.

### Docs links in the ASH source

ASH itself names docs pages: help text and error messages point at the site, `ash
get-genai-guide` fetches a docs file from GitHub by path, and some messages name a
heading. The static checks read every string in the package source (docstrings
excepted) and require that:

- a URL on the site reaches a page, directly or through a redirect, and its `#anchor`
  exists on the page it ends at;
- a raw or blob GitHub URL to a docs file names a file that exists. A redirect does not
  help here, because fetching the file does not follow it; when a page moves, the code
  must change too;
- a GitHub URL to any other repository file names a file that exists;
- a docs path (`docs/content/...md`) exists, and a heading the text quotes beside it
  (`'Some heading' in docs/content/page.md`) is a heading on that page.

An f-string is read with each placeholder replaced by the constant it names. A URL
whose path depends on anything else cannot be checked, and is reported as such.

## Run the checks locally

Run these from a checkout of the repository.

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
# Every static check, as the lint job runs them
uv run python scripts/verify_docs_freshness.py

# The examples of one page, through the runner
uv run pytest tests/integration/docs/test_docs_examples.py --run-integration -n 0 -k getting-started

# The examples of one lane (docs-examples when none is named)
ASH_DOCS_LANE=docs-examples-online uv run pytest tests/integration/docs/test_docs_examples.py --run-integration -n 0
uv run pytest tests/integration/docs/test_docs_examples.py --run-integration -n 0 --docs-lane docs-examples-online

# The site, as the docs job builds it
uv run mkdocs build --clean --strict
```

`verify_docs_freshness.py` prints PASS or FAIL for each check, with the findings under
each failing one, and exits 1 when any check fails. A check that raises did not run:
it prints ERROR with the error, and the script exits 2. Several checks list files with
git, so run the script in a git checkout rather than an extracted copy of one. The
expression in
`pytest -k getting-started` selects pages by path, so it runs every
page whose path contains `getting-started`. To check that the runner and the checks
themselves still catch what they should:

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
uv run pytest tests/unit/test_docs_checks_can_fail.py tests/unit/test_docs_freshness_gate_can_fail.py
uv run pytest tests/integration/docs/test_docs_runner_can_fail.py --run-integration -n 0
```

### Check docs against another checkout's code

Docs written for code that is not on main yet are checked against a checkout that has
it, while the pages stay in their own checkout. Run the checks with the code
checkout's interpreter and name the docs checkout. Every ASH import, the CLI, the
config models, and the environment variables come from the interpreter's ASH; every
page, the nav, `mkdocs.yml`, the redirect map, and the fixtures come from the docs
checkout. Both commands print which package and which docs root they used.

<!-- doctest: illustrative reason="needs two checkouts of this repository" -->
```bash
CODE=../code-checkout
DOCS=$PWD

"$CODE/.venv/bin/python" "$DOCS/scripts/verify_docs_freshness.py" --docs-root "$DOCS"

"$CODE/.venv/bin/pytest" "$DOCS/tests/integration/docs" --run-integration -n 0 --docs-root="$DOCS"
```

Use the code checkout's `pytest` rather than `python -m pytest` from the docs
checkout: `python -m` puts the current directory first on the import path, and the
docs checkout's copy of the package would then be the one imported. Pass the option to
pytest as one word, `pytest --docs-root=<checkout>`: pytest reads a separate value as
a test path before the option is registered, and when the tests and the docs come from
different checkouts it then loads both checkouts' `tests/conftest.py` and stops with
"option names {'--run-slow'} already added".

The reference page generators take the same two checkouts: each documents the ASH its
interpreter imports, and compares its page in the docs checkout with what it generates
(`generate_cli_docs.py --docs-root "$DOCS" --check`). Run them from any directory; each
prints the package it documents.

<!-- doctest: illustrative reason="needs two checkouts of this repository" -->
```bash
CODE=../code-checkout
DOCS=$PWD

for page in cli_docs config_reference converter_reference env_var_reference \
    mcp_tool_reference reporter_docs scanner_reference; do
  "$CODE/.venv/bin/python" "$DOCS/scripts/generate_$page.py" --docs-root "$DOCS" --check
done
```

Without the check option, each rewrites its page instead. The MCP tools generator also
writes the agent plugins' tool reference, so after rewriting it, copy that into every
plugin from the docs checkout:

<!-- doctest: illustrative reason="needs a checkout of this repository" -->
```bash
cd "$DOCS/ash-agent-plugins"
uv run --project agentic-coding/transpiler agentic-plugins build
```

A generator's run is offline and leaves the home directory alone: uv and pip may not
reach an index, every proxy variable points at a local port that refuses connections,
and uv's and the XDG cache, data, and config directories are temporary ones that are
removed when it exits. Building the scanner plugins asks each tool for its version, and
online that used to install the tools into the home directory.

## Feature coverage of the examples

The `docs-examples` job also measures which of ASH's features the passing examples
reach. While the examples run, coverage.py measures the Python processes a block starts:
the `ash` command, a Python block, and the Python processes ASH itself starts. A process
that saves no data, such as one that ends in `os._exit`, is not measured; the end of the
next section lists those. Each block is measured on its own, and the runner records
whether it passed. After the examples, `scripts/docs_feature_coverage.py` reads the
features from the code, so no list of them exists to fall out of date, and checks which
of them a passing block reached. The features are the commands and options of the `ash`
CLI, the scanners, reporters, and converters ASH registers, the rows of the
[configuration reference](../reference/configuration.md), and the tools of the MCP
server.

When a case is doubtful, the check reads the feature as not reached. A feature that is
wrongly read as not reached costs one line in the baseline, which the change that fixes
the reading then deletes. A feature that is wrongly read as reached stays out of the
baseline for good.

### What counts as reaching a feature

Only a block that passed counts, and only when its marker expects exit 0 or 2, or exit 1
from a scan that wrote its results (see [Exit codes](../reference/exit-codes.md)). ASH
exits 1 when a scan's scanners fail, and also when it refuses a command, as it does for
`--use-existing` with no results to use. A block that shows ASH refusing something
reaches code without showing that the feature works, so an exit 1 counts only through a
process of the block that itself ran the part of the scan that writes its results. A
block's processes share its exit, so a block that runs a scan and then a command that
refuses with exit 1 shows the scan and nothing of the command. A block marked
`expect-exit=nonzero` or `expect-exit=any` never counts, and neither does one that shows
`ash dependencies install` refusing a tool it cannot select. The check goes by the
command a line runs, not by its first word: an option typed before `dependencies` does
not hide that command, and the word `dependencies` as an option's value is not it.

A block counts only if it leaves nothing running. When a block's shell exits, the runner
ends whatever still runs in the block's process group and fails the block, and its
report names each process by its pid and command. A process left behind keeps the
coverage context of the block that started it, so what it ran after the block ended
would be credited to that block, though nothing in the block shows it. A reader's shell
returns when the example's commands do, so such an example behaves differently for the
reader too. A block that starts a process in the background ends with `wait`, or stops
the process and waits for it to end; a block that cannot is marked `illustrative`. A
process that leaves the group, such as a daemon that detaches into a session of its own,
is not seen. ASH's express daemon is one, and it is not measured either: a daemon
started on its own begins without the coverage variables, and one a scan starts for
itself ends in `os._exit`, so it gives no credit.

A command, scanner, reporter, converter, or MCP tool counts when a passing block runs its
code. The code that counts starts after the function's leading guards, the early exits
it opens with (an `if` with no `else` that ends in `return` or `raise`). Those run on
calls that do none of the function's work: the scan runs before every other
subcommand and returns at once, so a block that ran any other command would otherwise
reach it. An early exit after a statement that does work lies inside that code as well,
because a reporter that builds its report and then returns early on an empty one has
run; the paragraphs below say which exits count. A scanner's or converter's work
method is the exception: it counts past its last
early exit. It opens with resets and then the checks that end a scan that has nothing
for it to do, and every scan runs every enabled scanner and every converter, so a scan
that skipped one would otherwise count as running it.

A call that left a function by a refusal shows nothing of it. In the code that counts, an
`if` whose body ends in `return` or `raise` is a way out, and the check reads each one as
a refusal. A block can pass after one: `ash plugin verify` exits 2 for a transcript
directory that is missing, and 2 is also the exit for findings; `ash express stop`
returns and exits 0 when no daemon answers; a `|| true` after a command hides its exit
1; an MCP tool returns its refusal as data. So a feature counts only when no process of
the block ran the body of one of its refusals, and a block that ran one refused call and
one completed call of a command shows nothing of it.

A way out that follows the work is not a refusal. `ash express status --json` asks the
server for its status, prints it, and returns; a reporter that reads the findings returns
early on an empty report; `ash config validate` returns when a scan accepts the file. The
script lists these exits in `LATE_EXITS` and reads every other way out as a refusal, so
a feature whose normal exit is missing from the list reads as not reached, and the change
that finds one adds it. The check does not see an exit written as a call, such as
`sys.exit(1)`, one in an `except` block or on the same line as its `if`, or one that a
function it calls takes for it.

Two plugins that share one work method, as `opengrep` and `semgrep` share the scan
method of one base class, cannot be told apart by that method alone. Each also has
methods of its own, defined in its own class, that the shared method calls, and it
counts only when a passing block ran the shared method and every one of them: a run that
reached one of two may have stopped between them. A plugin that shares its work method
and has no such method makes the check exit 2 and names the plugin.

An option counts when a passing block gives it on its command line and also runs the
code that reads it: the command's code, the option's own callback, or the body of an
`if` in the command's code whose test reads the option. `ash --version` prints the
version and leaves before the scan's own code, so that branch is what it reaches. A
branch that runs because an option was not given shows nothing about the option, since
the block must give it. An option typed before a subcommand counts for the subcommand
when ASH passes it on.

A row of the configuration reference counts in one of two ways, and in both the block
must also run the code that applies the config:

- A passing block sets it with `--config-overrides`. The key before `=` or `+=` counts,
  and so do the keys inside a JSON value: the keys of a mapping, or of each mapping in a
  list, as rows under the key's items. A value that is not JSON, such as the YAML form
  `{key: value}`, counts only the key before it.
- A passing block loads a config that an earlier block of the same session saved with
  `save-as`, and the saved config sets the key.

A block that loads a config read one file, not every config its page saved. A saved
config counts for it only where the page shows the block can have read that file, and
that the file still held what the page saved:

- It is the latest save of its path in the session, at or before the block. A later save
  of the same path replaced it, and a save after the block changed nothing the block read.
- It is a full ASH config, of kind `ash` or `pyproject`. A config fragment never counts:
  loaded as a file, its keys sit at the root of the file, not under its `at=` prefix.
- The block names the file with `--config`, or with a literal `ASH_CONFIG` assignment in
  the block itself. Or the block names no config, and the file is the one config
  discovery picks. Discovery picks one file in the directory it searches (the
  `--source-dir` the command gives, otherwise the working directory) and never merges two,
  so when a page saves two files that discovery reads, only the first in discovery's own
  order counts, whatever order the page saved them in. A fragment saved under that name
  hides the files below it. Only the scan and the `ash config` commands that read a
  config discover (`get`, `update`, `lint`, `validate`, and `validate-plugin-dependencies`).
  `ash report` does not.
- A file does not count through discovery when the block gives `--config`, or when
  `ASH_CONFIG` or `ASH_SOURCE_DIR` appears in a shell block of the session up to the
  block: a named file replaces discovery, and the directory a variable names cannot be
  read from the page.
- Nothing counts once a shell block of the session, at or before the block, holds one of
  the words `cd`, `pushd`, `popd`, `eval`, or `source`, or a `.` followed by a file to
  read. The runner carries the directory a block ends in into the next block of the
  session, while saved files stay in the page's project, so after a change of directory
  the file a scan read cannot be told. The check reads the word wherever it stands, in
  quotes and comments too, so an example that only mentions `cd` stops the credit.
- The block does not start its scan in another directory with `env -C DIR` or
  `env --chdir=DIR`, and its marker does not set `ASH_CONFIG` or `ASH_SOURCE_DIR` in its
  `env` list. Neither shows in the text of the block, and each moves the scan to a file
  the page did not save under that name.
- The file still held what the page saved. A save counts for nothing when a block of the
  session after it, up to and including the block that loads it, may have changed what
  the scan reads in its place. The check reads those blocks as text and decides toward
  "may have": a redirection, `rm`, `mv`, `cp`, or `tee` that names the file, a directory
  that holds it, a glob that matches it, or any name config discovery reads (a file
  written under a higher name outranks the save); an `ash config` command that writes,
  such as `ash config init` or `ash config update`; a program the check does not know to
  leave files alone, such as `sed -i` or a script; and every Python block, which the
  check does not read. A block that only reads the file (`cat`) or writes another one
  (`> notes.txt`) leaves the save in place. So does a loading block that is one
  `ash config update` or one `ash config lint` and nothing else: the command reads the
  file before it writes anything.

To make a config count, save it with `save-as` under a name the command reads, after any
block that writes files of the project, and run the scan in the same session without
changing directory. The check cannot see a file that a shell block writes, so it never
counts one.

The measurement sees only what coverage.py records. A process that is not Python, or
that does not start coverage.py (a scanner's own tool, a container), is not measured,
nor is the Python of a sandboxed scanner, nor a process that is killed before it saves
its data. A process that ends in `os._exit` is not measured either: the runner has
coverage.py re-arm itself in a forked child, but not save inside `os._exit`. A pool that
is shut down by its `with` block ends the workers still alive with SIGTERM, one of them
perhaps in the middle of that save, and the data file it leaves cannot be read, which
stops the check. A pool worker and the forked scans of ASH's express daemon end there,
so a feature that only such a process reaches can only read as not reached, never as
reached. That holds for a pool that forks its workers, as pools do on Linux, where the
`docs-examples` job runs. On macOS a pool starts its workers with the `spawn` method by
default: each one is a new interpreter that exits normally and saves its data, so it is
measured, and a pool shut down while one of them saves can still leave a data file the
check cannot read. A run of the examples with coverage on macOS can therefore stop the
check with exit 2.

### Read the report

The check prints its report to the job summary, and writes `docs-feature-coverage.md`
and `docs-feature-coverage.json` to the job's `docs-feature-coverage` artifact, with the
baseline file the run would write. The report starts with the figure, how many features
an executed example reached out of how many, and a table with the same count for each
kind of feature. A list says what the run read: the pages with a record, the pages the
runner selected, the blocks that ran and passed, the coverage data files, and the
contexts in them. A page the runner selected that left no record, or a block that never
ran, shows there as a gap.

Then comes the verdict of the gate. A failing class lists up to fifty feature ids and
counts the rest. The last line counts the features that the docs present but no executed
example reaches. For a feature that is presented, the fix is to make its example run;
for one that is not, the docs need an example first.

The JSON report lists every feature with its id and kind, whether a passing example
reached it, whether any block shows it, the pages of the examples that reached it, where
its code is, and a note. The note says when a plugin shares its code with another one.

### The baseline only shrinks

`scripts/docs_feature_coverage_baseline.txt` lists the features that no example
reaches, one id per line in sorted order, so the check can pass while examples are
still missing. It may only shrink. A feature that no passing block reaches fails the job
unless the file lists it, and a feature is never added to it: a new command, option,
plugin, or config key ships with an example that reaches it. The check fails when:

- a feature that no passing example reaches is missing from the file, because it is new
  or because its examples stopped reaching it;
- a line names no feature, because the feature was renamed or removed. Delete the line
  with it.

On a pull request and in the merge queue, the check also gets the base branch's file, and
fails when:

- a line names a feature an example now reaches. Delete the line in the same pull
  request;
- a line is one the base branch's file lacks. A pull request may not add one.

Without the base branch's file, as on a push or on the pull request that adds the file,
those two are not checked, and a line for a feature an example reached is printed as a
warning that says to delete it.

The check exits 1 when the gate fails, and 2 when the run cannot show anything: no block
records, no readable coverage data (one data file that is empty or damaged is enough,
and the check leaves every data file as it found it), no passing block, records from
another version of the docs, an inventory that cannot be built the same way everywhere,
or a function the check reads a block's reach from, such as config discovery, that it
can no longer find or call. To measure the examples in a checkout, start from an empty
data directory: a run adds to the data files already there under the same block names,
so a block that no longer reaches a feature would still be credited with it by the
earlier run.

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
# Start from an empty data directory, since a run adds to the one it finds
rm -rf .docs-coverage

# The examples, measured into a directory given as an absolute path
ASH_DOCS_COVERAGE_DIR="$PWD/.docs-coverage" uv run pytest tests/integration/docs/test_docs_examples.py --run-integration

# The report and the gate, as the job runs them
uv run python scripts/docs_feature_coverage.py check --data .docs-coverage --out .docs-coverage/report
```

## Run the CI examples with their runners

The pipelines on the CI pages also run, each under its CI system's own local runner, in
the Docs CI Runners workflow,
[`ash-docs-ci-runners.yml`](https://github.com/awslabs/automated-security-helper/blob/main/.github/workflows/ash-docs-ci-runners.yml).
It runs on a pull request that changes a path its `paths` filter lists, such as a CI
page or its template, the harness and its pins, the fixture, or the install, scan, and
report code the runs check. It also runs from the Actions tab, for every leg, or the legs
of the runner its `legs` input names. A required check that does not run blocks the
merge, so this path-filtered workflow is not a required check, and `required-checks`,
which stands for the jobs of the "ASH - Unified CI" workflow, does not cover it.

Each leg of its matrix is one runner on one page, and runs every block of that page the
runner can run:

| Kind | Runner | Legs |
|------|--------|------|
| `github-actions` | nektos/act, which runs each job on the hosted runner itself | `act`, one for each page whose GitHub Actions blocks it runs |
| `gitlab-ci` | gitlab-ci-local, which runs each job in its `image:` | `gitlab-ci-local` |
| `jenkinsfile` | Jenkinsfile Runner | `jenkinsfile-runner-lts`, on the LTS core of Jenkins pinned in `runners.toml`, and `jenkinsfile-runner-bundled`, on the core the Jenkinsfile Runner release is built against |
| `buildspec` | the AWS CodeBuild local agent | `codebuild-agent` |
| `circleci` | the CircleCI CLI: `circleci config validate` and `circleci config process`, then `circleci local execute` | `circleci` |
| `azure-pipelines`, YAML `jenkins` | none; these blocks get the static checks only | none |

The core that Jenkinsfile Runner's release is built against is past its upstream support
period. Its leg runs only on a GitHub-hosted runner's throwaway VM, with no listener and
no credentials.

### How a run is set up

Each block a leg runs is one test of `tests/integration/docs/test_docs_ci_runners.py`,
from the census in `scripts/docs_checks.py`. For each one:

- The block, merged into the pipeline it extends if it is a fragment, is committed as
  the pipeline file of a new git repository made from the default fixture,
  `sample-project`, with a bare repository holding `main` as its `origin`. For a pull
  request or merge request event, a branch adds one commit with `changed.py`, whose one
  finding is a `subprocess.call` with `shell=True` (bandit B602).
- The leg checks out the pull request's head commit, not the merge commit (on a
  dispatch, the commit it was dispatched on), and builds its wheel. In the block's
  install line, the release becomes that wheel, which gitlab-ci-local and
  `circleci local execute` mount into the job's container. The CodeBuild agent cannot
  mount it, and a wheel in the source would be scanned, so there the install line names
  the head commit, which pip installs with git. A call of ASH's reusable workflows
  becomes a call of the pull request's own copy in the fixture, with `ash-version` set
  to the head commit. A GitLab job on ASH's own image,
  `registry.example.com/security/automated-security-helper:ci`, runs on the image the
  run builds under that name from the checkout's `Dockerfile` (the `ci` target).
- Each rewrite is an exact replacement, or an insertion at a place read from the
  pipeline (its parsed YAML, or a Jenkinsfile's `sh` script), whose count is recorded.
  A block the rewrites cannot follow fails its test: one with none of the install forms
  they know, or one that could still get ASH from somewhere else, such as another
  install of Python packages, another reference to ASH's repository, or an image of ASH
  the run does not build. So an edit to an install line cannot quietly test the
  release. The install checks read the pipeline's commands as written, so a command
  assembled at run time from variables is not seen.
- After each install, the rewrite adds a command that prints the installed
  distribution's `direct_url.json`. In a job on the image the run builds, it adds one
  right before the first command that runs ASH, which prints from inside the image a
  one-line record of the installed ASH: its version, its `direct_url.json` if it has
  one, the number of its package files and one SHA256 of their paths and SHA256s, and
  the SHA256 of its `METADATA` and `entry_points.txt`. The fixture's copy of
  `run-ash-security-scan.yml` gets one counted step, right after its one
  `uvx --reinstall` step (the scan), that prints the record of the ASH the scan ran,
  even when the scan failed; the repository's own workflow is not changed.
- Each runner starts with an environment built from nothing: a new, empty home
  directory, a `PATH` of the directory that holds the runner, then a fixed system
  `PATH`, `LANG`, the tool download cache of its pytest session (the runs and the
  controls each have their own), and only the variables that runner needs. An `ash`
  that records that it ran is first on the test process's own `PATH`, and the session
  fails if any pipeline reached it.
- Each launch has a time limit, the matrix row's `launch_timeout`. While the runner
  runs, the test process is the child subreaper of what it starts, so a process whose
  parent ends stays below the test process, and the runner's environment holds a
  marker of that launch's own, which the processes it starts inherit unless they clear
  their environment. When the runner ends, or runs out of time, the processes in its
  process group, those the launch started below the test process, and those whose
  environment holds the marker get SIGTERM, and those still running after a short
  grace SIGKILL. Then the containers the Docker daemon gained while the runner ran are
  removed, before the next block runs. If any of them is left, the test fails. A
  process that another service starts for the run, and that gets neither the marker
  nor a new container, is not found.
- Each Jenkins home stays in pytest's work directory, outside the output directory the
  workflow uploads; only the build's log, `build.xml`, JUnit record, and archive are
  copied out.
- The runners and tools are pinned by SHA256 and the images by digest, in
  `tests/integration/docs/ci_runners/runners.toml` and the Jenkins plugin lists beside
  it, and every image the leg pulls is checked against those digests and the images the
  run builds.

### What a run checks

Every runnable block expects ASH to exit 2 on the fixture's findings. A test passes only
when its run shows all of these:

- the runner's own result: the jobs that gate on findings fail under act,
  gitlab-ci-local exits non-zero and the exit code its gate job reads is 2, the build
  fails under Jenkinsfile Runner and `circleci local execute`, and the BUILD phase
  fails under the CodeBuild agent;
- ASH's verdict line in the log, such as
  `ERROR (2) Exiting due to 3 actionable findings found in ASH scan`, with the count the
  fixture plants: two findings in `app.py`, one more in `changed.py` on a pull request
  or merge request branch, and only that one for a scan of the changed files;
- the reports where the page says the pipeline keeps them: act's artifact store, the
  GitLab job's artifacts, the Jenkins build's archive and JUnit record, the CodeBuild
  agent's artifact and report directories, and for CircleCI a copy that the rewrite
  adds as the job's last step, because `circleci local execute` discards the project
  directory when the job ends;
- the actionable findings by file in `ash_aggregated_results.json`;
- under act, what the stubs recorded: the SARIF file each upload was given (on the
  sharded example only the last upload's, which must be the SARIF the merge step
  wrote), the check run the reusable scan workflow publishes, with one failed test per
  actionable finding, and, for a pull request, its comment; and each step that stops
  workflow commands printing its resume token;
- which ASH ran. Each printed `direct_url.json` must name the wheel the leg built, with
  its SHA256, or the head commit of the base repository, one for each print in each run
  of its job, and the wheel file must still have that SHA256 after the run. No line of
  the log may show ASH downloaded from a package index: a `pypi.org` or
  `files.pythonhosted.org` URL that names it, a `Downloading` line for it, or uv's
  `+ automated-security-helper==` line for a copy that came from neither a file nor a
  git URL. The job on the image the run builds is checked by its own record instead:
  its version, its package files (less bytecode and the revision file that each build
  writes for itself), its `METADATA`, and its entry points must match those of the
  wheel built from the same checkout, a `direct_url.json` in it must name a local file
  with that wheel's name, and the runner's log must name the image the run built, as
  its build recorded it.

After the runs, `tests/integration/docs/ci_runners/check_junit.py` checks that the leg
ran one test for each block the census gives it, and skipped none. The negative
controls in `tests/integration/docs/test_docs_ci_runners_can_fail.py` run the first
block of each leg, page, and install mechanism, the wheel or a git commit, with an
install that cannot succeed: a wheel path that does not exist, or a commit no
repository has. In each, the job's script must start, a line it prints must name the
broken input with the installer's refusal of it, and the run must fail with no verdict
line, so a pipeline that fails for another reason is not taken for one that ran the
ASH under test. The job on the image the run builds installs nothing, so it has no
control. One more control checks that the outer `ash` never ran, and
`check_junit.py --controls` checks that every control ran.

The runs start containers that are given the Docker socket, as the CodeBuild agent and
`circleci local execute` do, so the tests refuse to run anywhere but a GitHub-hosted
runner unless `DOCTEST_CI_RUNNERS_ANYWHERE=1` is set. The refusal is an error, not a
skip. Set the variable only on a machine you can throw away, whose Docker daemon
nothing else uses: each launch removes every container the daemon gained while it
ran. A launch also needs Linux's child subreaper and `/proc`, and is refused before it
starts on a host without them. Unless pytest is started with `pytest --run-ci-runners`,
it deselects these tests, so the unit and integration jobs never run them. Listing the
tests starts no runner, and shows which blocks each leg runs:

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
uv run pytest tests/integration/docs/test_docs_ci_runners.py --run-integration --run-ci-runners --collect-only -q -n 0
```

### What the runs do not check

- Job permissions and GitHub's services. act gets no token, and the actions that write
  to GitHub (code scanning uploads, pull request comments, and check runs) are replaced
  by stubs that record what they were given.
- What GitLab, GitHub, and CodeBuild do with the reports, such as GitLab's merge request
  widget or a CodeBuild report group. The runs read the files the jobs keep.
- Other Jenkins agents. The Jenkinsfile runs on Jenkinsfile Runner's built-in node,
  which an init hook labels `linux`, on the hosted runner itself.
- Other CodeBuild images and container mode. The agent runs the pinned
  `aws/codebuild/amazonlinux-x86_64-standard:5.0` build image, and is given neither the
  host's AWS credentials nor privileged mode.
- CircleCI's cache and its uploads. The runs check nothing about `restore_cache`,
  `save_cache`, `store_test_results`, or `store_artifacts`.

## Versioned docs

The site is published as versions with [mike](https://github.com/jimporter/mike). Each
version is a directory of the `gh-pages` branch, and `versions.json` at the root of the
branch lists them for the version selector in the site header.

- Every push to `main` publishes the version `main`, titled "main (unreleased)". Its
  pages carry no notice or banner. Its
  [version-pinned pages](releases.md#version-pinned-pages) are served as committed,
  so their install commands pin the current release: a reader of the `main` docs
  installs the latest release, never `main`. Where a
  template needs the release number itself, as in a sample of `ash --version` output,
  it writes `{{RELEASE}}`; the ref of an install command is written `v{{VERSION}}`,
  the placeholder the release tooling moves, and the static checks report
  `{{RELEASE}}` written as such a ref anywhere but a table row or a `text` block.
- Running the docs workflow by hand on a release tag `vX.Y.Z` publishes the version `X.Y.Z` (see
  [Releases and versions](releases.md#the-documentation-site)). The newest release also
  gets the `latest` alias. `latest/` is a full copy of it rather than a redirect, and
  every version names its `latest/` page as the canonical one for search engines. A
  patch release for an older line is published without moving `latest`.
- A page of a release that is not the latest shows a notice saying so, with a link to
  the latest release.
- Any other tag, such as a prerelease or the retired floating `v3` (frozen at
  v3.8.0), publishes nothing.

The deploy also manages the root of the branch. The root `index.html` redirects to
`latest/`, or to `main/` until a release has been published, and every page path of
that version has a redirect at the root that keeps the `#anchor`. So
`/how-to/install/#install-from-main` still works, and so does an old page path that
`docs/redirects.yml` maps, through the redirect the build writes for it. Everything
else at the root is removed on each deploy, except `.nojekyll`, `CNAME`, and
`versions.json`. To keep another file there, add it to `ROOT_KEEP` in
[`scripts/docs_versions.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/docs_versions.py).

That script does all of the publishing. The workflows never run `mkdocs gh-deploy`,
which replaces the whole branch with one unversioned build and so would delete every
version; the site check in the lint job fails if one does. `strict: true` in
`mkdocs.yml` makes every build strict, including the ones mike runs. To preview a page
that still has warnings, use `mkdocs serve --no-strict`.

### Previewing the versions

`mkdocs serve` shows one version. To see the version selector and the notices,
publish to a local branch and serve that. Unless it is told to push, the deploy only
commits to the branch it is given, and a branch other than `gh-pages` keeps the
preview apart from the real site:

<!-- doctest: illustrative reason="runs in a checkout of this repository and starts a server" -->
```bash
uv run python scripts/docs_versions.py deploy --ref refs/tags/v0.0.1 --branch docs-preview
uv run python scripts/docs_versions.py deploy --ref refs/heads/main --branch docs-preview
uv run mike serve --branch docs-preview   # http://localhost:8000/, stop with Ctrl+C
git branch -D docs-preview
```

The ref only names the version: both commands publish the docs in your working tree.

### What the versions check does

The `build-docs` job runs `uv run python scripts/docs_versions.py check`. It
publishes 0.0.1, then 0.0.0, then `main` to a throwaway branch of the checkout, with
every proxy pointing at a port that refuses connections, so a build that needs the
network fails. Before publishing it puts stand-ins for an unversioned site at the root
of the branch: a stylesheet, a sitemap, a page no version has, and an old page from
`docs/redirects.yml`. The check fails unless:

- `mike list` and `versions.json` show the three versions, with `latest` on 0.0.1 only,
  because 0.0.0 is older;
- every page of every version configures the version selector and loads the theme
  script that reads `versions.json`;
- every page of a release carries the outdated notice, and no page of `main` carries
  a notice or an announce banner;
- `latest/` is a copy of 0.0.1, and the other versions name `latest/` as canonical;
- the version-pinned pages of each release pin that release and no other. On `main`,
  outside tables and `text` blocks, they pin exactly the current release, in every
  install-command form that a page uses in 0.0.1. The committed pages pin the current
  version, which is neither 0.0.1 nor 0.0.0, so this fails unless every release build
  rendered the pages from their templates;
- the root redirects every page of `latest/`, the old page redirects to its place under
  `latest/`, and the stand-ins are gone.

It deletes the branch afterwards and never pushes. It prints how many versions, pages,
and redirects it checked. `tests/unit/test_docs_versions.py` plants each defect the
check exists for (a missing setting in `mkdocs.yml`, a template without the notices,
aliases that are not copies, a root left unversioned, an older release that takes
`latest`, a release's pinned pages left unrendered, a committed page pinning the wrong
release) on a small site, and requires the check to report it.

## What a failure means

Each static finding is one line: the file and line, the check in brackets, and the
problem. Runner failures name the page, the line of the block, the command, the exit
code, and the end of the output. A refused `save-as` reports `save-as refused` and the
reason instead of an exit code. An output sample that does not match reports the first
sample line the output lacks, as `'<line>' is not in the output of the block at line
<N>`, with the end of the output.

### `markers`

| Message contains | Fix |
|------------------|-----|
| has no language | name the language; use `text` for output |
| cannot run in the docs job | the runner has no interpreter for the block's language (Windows shells, zsh, fish): write it as a `bash` or `console` block that runs, or in prose; a new `illustrative` marker is refused |
| a blank line separates this marker | delete the blank line under the marker |
| not directly followed by a fenced code block | move the marker to the line above its fence, or delete it |
| unknown mode, is not a key of | use a mode and key from the tables above |
| needs reason=, is a placeholder | say why the block cannot run |
| names no directory | use a fixture from `tests/test_data/docs_fixtures` |
| is not a relative path, leaves the page's project | give `save-as` a path inside the project, without `..` |
| never saves it | drop `illustrative` to save the block without running it, or drop `save-as` |
| may only carry save-as | name a mode for the other keys |
| is not a capability, names an empty capability, twice | name each capability once, from the table in [Capabilities and lanes](#capabilities-and-lanes) |
| is served by no single lane, is served equally by | a block runs in one lane: split it into blocks that each need what one lane provides |
| a session runs in one lane | mark the block `fresh`, so it starts a session of its own |
| never closed | close the fence; everything after it was read as code |
| marked output but follows no run block | put the sample directly after the block whose output it shows, or drop the marker |
| expect-exit=any checks nothing about the block | give the exit code the block ends with, or put an output sample directly after it |
| config kind=ash-output needs model= | name the output model the block is part of |
| drops out of the runner census, a groovy block takes config kind=jenkinsfile | mark the `groovy` block `config kind=jenkinsfile`, with `runner=none` and a reason when no runner can run it; fence a `jenkinsfile` block as `groovy` first |
| config kind=jenkinsfile is a groovy block | fence a declarative Jenkinsfile as `groovy`; mark a YAML Jenkins definition `config kind=jenkins` |
| has no runner, has no merge rule, takes no event=, is not an event of | use the key only on a kind that takes it (see [CI pipelines](#ci-pipelines)) |
| names no earlier block on this page saved with, can extend only a block of its own kind, cannot also be saved | point `extends=` at a block above it, of its own kind, saved with `save-as=` at that path |
| runner= takes only none, runner=none needs reason=, reason= goes with runner=none | mark a block no runner can run `runner=none reason="..."`, and give `reason=` only there |
| is not in the illustrative seed | the list takes no new marker: make the block run, or take it out (see [the illustrative ratchet](#the-illustrative-ratchet)) |
| the seed has a line for this page | the marker was converted or deleted: delete its line from the page's file in `docs/illustrative-seed`, and the file once it has no line left; keep `docs/illustrative-seed/.gitkeep` |
| shows a command that nothing runs | fence the block as `bash` so the runner executes it (as `console` when it shows `$` prompts with their output), mark it `output` when it is what the block above prints, or write the command in prose |
| no block on this page shows this command | the block was converted or deleted: delete its line from `scripts/docs_unexecuted_commands_seed.tsv` |
| malformed seed line, is not the name of a page's seed file, which belongs in, which does not exist | a seed file has a line in the wrong shape, a name that is not its page's, a line for another page, or a line for a page that is gone: fix the file the finding names |
| looks like a generated-block marker, marker is repeated, has no end marker, has no begin marker, comes before the begin marker, blocks do not nest, is closed at line, holds a carriage return | a pair of generated-block markers is not well formed: write the begin and end marker exactly as [Generated blocks in a hand-written page](#generated-blocks-in-a-hand-written-page) shows, each alone on its line, begin first, one pair for a name, no pair inside another, and with LF line ends |
| is not registered in scripts/_matrix_destinations.py | the block names the support-matrix generator, and its registry does not list the block: add the entry to `BLOCKS`, or delete the markers |
| is registered in scripts/_matrix_destinations.py for this file | the registry lists a block the file does not hold: put its markers in the file, or delete the entry |
| registers blocks for, the list of generated blocks, BLOCKS, cannot be read | fix the file name in the registry, and keep `BLOCKS` a literal tuple of entries that each name a `file` and a `block` |

### `cli`

| Message contains | Fix |
|------------------|-----|
| is not an option of | the option does not exist on that command; the message suggests the nearest one |
| has no subcommand | the command does not exist; check the spelling, or an option's value that reads as a command |
| is a flag and takes no value | drop the `=value` |
| needs a value | give the option a value |
| takes no positional arguments | pass the path with an option such as the source-directory option |
| is not an option of any ash command | another program's option: put the program in the code span |
| a plugin's code wrote this row | put the program in the span, or write `ash --config` for ASH's own; the page is generated, so change the text in the plugin's code |
| The row sits between generated-block markers | a generator wrote this row, the one the message names: put the program in the span, or write `ash --config` for ASH's own, and change the text in that generator, not in the page |
| placeholder | a run block cannot contain `<placeholder>`; use a real value, or show the command in prose |
| `no __main__` | that module cannot be run with `python -m` |
| names no action, has no input | a GitHub Actions `uses:` of this repository names a path or input that does not exist |

### `env`

`is read only by the test suite or CI` means the name is real but only contributors
can use it: move it to a contributor page. Otherwise the name is not one ASH reads,
nor a build argument. Check the spelling against the
[environment variable reference](../reference/environment-variables.md), or delete it if the
variable was removed. If ASH builds the name at runtime, the finding says how many
lookups could not be resolved; make the lookup a literal or a module constant.

### `config`

| Message contains | Fix |
|------------------|-----|
| is not a field of ... ASH accepts it and never reads it | the key does nothing; use the field the model declares |
| ships no scanner (or reporter, converter) named | the plugin is not built in; load it with `ash_plugin_modules` in the same block, or mark the block `config kind=other` |
| this is not an ASH config | mark the block with its kind |
| does not parse | fix the syntax; JSON with comments is `jsonc` |
| ASH accepts this one | an `ash-invalid` block validated; make it fail for the reason it states |
| no step of the fragment replaces, more than one job, no longer parses | the fragment does not merge into the pipeline it extends; see the merge rules in [CI pipelines](#ci-pipelines) |
| any other text | the model's own validation error, with the path of the key |

### `python`

`does not parse` gives the line of the syntax error. `no such module` and `has no
name` mean an import does not resolve in the project's environment: the module was
renamed or removed, or the block needs an extra that is not installed. When the module
is one the page saves, `has no name ... the page saves` means the saved block does not
define that name, and `no such module` means no block saves it. `cannot run outside a
package` and `goes above the top-level package` are relative imports with no package
to resolve in: save the block inside one with `save-as=<package>/<module>.py`.

### `options`

| Message contains | Fix |
|------------------|-----|
| documents options or keys but names no section | add `<!-- doctest: options of=<section> -->` above the table |
| is not a key of | the row names an option the section does not have; the message suggests the nearest |
| says ..., but the default is | the code's default changed; state the one in the message |
| says required, but the default is / but the key is required | the key does (or does not) have a default |
| is not a value or a recognized phrase | write the default in one code span, and move any explanation to another column |
| the MCP server has no tool, defines no function or class, no module, is not in the code tree, declares no inputs | the `of=` names nothing in the code; the message says which part |
| has no key, ships no scanner named | a dotted config path in a code span does not exist |
| needs of= / an options marker goes on the line directly above a table | fix the marker |
| that no row names; the marker says the table is complete | add a row for the key, or drop `complete` |
| states defaults, but it is not compared | head the column Default, or Enabled by default (On once loaded on the scanner reference) for whether each plugin is on, or Loads by default for whether a scanner's module loads without being named |

### `files`

| Message contains | Fix |
|------------------|-----|
| which no reporter ASH registers writes | the file name is misspelled or the reporter's extension changed; the message suggests the nearest name |
| ASH writes no reports/ | name a report or a file a reporter writes beside it; a plugin example's report only on a page that documents the plugin |

### `scanners`

| Message contains | Fix |
|------------------|-----|
| is not a scanner ASH ships | fix the name; the message suggests the nearest one |
| is an alpha plugin, not a built-in scanner (or the reverse) | move the name to the column for its kind |
| is not one scanner name | list scanner names in the column, with any note in parentheses |

### `code-links`

| Message contains | Fix |
|------------------|-----|
| no page on the site serves this URL | a page the code links to moved; add a redirect, or change the URL in the code |
| has no anchor | the heading the URL points at was renamed; restore the heading or change the URL |
| does not exist in the docs | the docs file the code names moved or was removed; change the code |
| a fetch of the file does not follow it | the code fetches a docs file that moved; change the path in the code |
| that page has no such heading | the code quotes a heading that was renamed |
| is built at runtime | the URL's path is not a constant; write it as a literal so it can be checked |

### `links`, `nav`, `redirects`, and `site`

| Message contains | Fix |
|------------------|-----|
| does not exist | fix the path |
| has no heading or anchor | fix the anchor; heading IDs change when a heading is reworded |
| mkdocs cannot serve | link to the GitHub URL the message gives |
| links to a directory | link to the page in it |
| no page on the site serves this URL | the page moved; update the link or add a redirect |
| no reader can reach it | add the page to a `.nav.yml`, or to `not_in_nav` with a reason |
| doesn't match any files or directories | a nav entry or glob reaches no page that is not already listed elsewhere |
| nav entry ... names no page | a titled nav entry points at a page that does not exist |
| still exists, which is not a page, itself redirected | fix the entry in `docs/redirects.yml` |
| must be 'warn', does not pass --strict, hooks does not list | `mkdocs.yml` or the `build-docs` job lost a strict-build setting; restore it |
| the versioned site needs, the mike plugin is not listed | `mkdocs.yml` lost a setting the [versioned site](#versioned-docs) depends on; restore it |
| replaces the whole gh-pages branch | a workflow runs `mkdocs gh-deploy`; publish with `scripts/docs_versions.py deploy` instead |
| scripts/docs_versions.py deploy (or check) is not run, does not start | the docs workflow lost the step that publishes the versions, or the `build-docs` job lost the step that checks them |
| the workflow that builds the docs does not exist, the docs workflow does not exist | `ash-unified-ci.yml` or `ash-repo-docs.yml` was renamed or removed; the checks read the build from the first and the deploy from the second |

### `templates`

| Message contains | Fix |
|------------------|-----|
| is the ref of an install command | a template writes `{{RELEASE}}` where a command names the ASH it installs; use `v{{VERSION}}` there, or move the release number to a table or a `text` sample (see [Version-pinned pages](releases.md#version-pinned-pages)) |
| nothing was checked | the template manager lists no target with a template |

## Add a generated reference page

A reference page that restates the code (a list of options, variables, scanners, or
tools) is generated, never written by hand. To add one:

1. Write `scripts/generate_<name>.py`. It renders the page from the code (the click
   tree, a pydantic model, or the plugin registry) and writes it under
   `docs/content/reference/`. Run as `generate_<name>.py --check`, it writes nothing,
   compares what it would write with the committed file, prints a diff, and exits
   non-zero if they differ.
   [`scripts/generate_reporter_docs.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/generate_reporter_docs.py)
   is a complete example: it writes the whole page, accepts
   `generate_reporter_docs.py --check --docs-root <dir>`, and keeps its hand-written
   columns in a table, `REPORTER_DOCS`, that it requires to cover every registered
   reporter.
2. Start the page with a banner that says `Generated by scripts/generate_<name>.py` and
   gives the command that regenerates it, `uv run python scripts/generate_<name>.py`,
   so a reader who wants to change it knows not to edit it.
3. Add the script and its page to `REFERENCE_PAGES` in
   [`tests/unit/test_generated_docs_freshness.py`](https://github.com/awslabs/automated-security-helper/blob/main/tests/unit/test_generated_docs_freshness.py).
   That one entry runs `generate_<name>.py --check` in the unit suite, so the suite fails
   when the code changes and the page does not, and checks the banner in the page's
   first 600 characters. The docs checks read the same entry: the check for commands
   shown in blocks that nothing runs
   ([The illustrative ratchet](#the-illustrative-ratchet)) leaves a page's usage lines
   out only when this entry names the page and the banner from step 2 names the script
   the entry gives it.
4. Add the page to `GOLDEN` in
   [`.github/scripts/check-snapshot-trailers.py`](https://github.com/awslabs/automated-security-helper/blob/main/.github/scripts/check-snapshot-trailers.py),
   so a commit that changes it needs a `Snapshot-Update:` trailer.
5. Add the page to `.nav.yml`. The static checks then cover it like any other page.

The implementation of all of this is in
[`scripts/docs_checks.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/docs_checks.py)
and
[`tests/integration/docs/docs_runner.py`](https://github.com/awslabs/automated-security-helper/blob/main/tests/integration/docs/docs_runner.py).
Page paths the checks depend on are constants at the top of `docs_checks.py`.

## Generated blocks in a hand-written page

A generated reference page is written whole. Some facts the code owns, such as which
operating systems a scanner runs on or how its tool is installed, also belong in pages
that people write, such as the README. Those pages hold a generated block: the lines
between a pair of markers belong to a script, and everything outside the markers stays
hand-written. The markers are HTML comments, so they do not render:

```text
<!-- BEGIN generated: support/scanners.readme (scripts/generate_support_matrices.py) -->
the lines the script writes
<!-- END generated: support/scanners.readme -->
```

- Each marker sits alone on its line and starts in the first column. The begin marker
  names the block and the script, from the repository root, that writes it. The end
  marker repeats the name. A name is used once in a file, blocks do not nest, and a
  marker inside a code fence is text.
- Do not edit the lines between the markers. The script replaces them on its next run,
  and its check, `generate_support_matrices.py --check`, fails with a diff of the lines
  that differ. To change the text, change the generator or the code it reads, then run
  the generator.
- A page rendered from a `.md.template` file holds the block in the template, and the
  generator writes the same lines into the template and the page. A block never holds a
  release-number placeholder, so it stays correct from one release to the next and a
  release needs no generator run.
- Every generator reads and writes its blocks through
  [`scripts/_generated_blocks.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/_generated_blocks.py),
  so all of them refuse the same mistakes. A missing, repeated, misplaced, or misspelled
  marker is refused with the file and the block named, and a block the generator has no
  body for is refused when it writes and reported when it checks.
- Whichever generator fills a block, its cells come from the code or say what is not
  known, and are never blank. They hold no `ash` command that someone typed, no release
  number, and no placeholder. A link is relative to the file the block lands in.

### How the docs checks treat a block

The static checks read the lines between the markers as written by the generator, the way
they read a generated page:

- A finding on one of those lines names the generator, because the text changes there and
  not in the page. A bare option such as `--config` in a generated row is reported with the
  script's name: write the program in the span, in the generator.
- Every page's markers must parse, whichever generator the begin marker names. A pair that
  does not is a `markers` finding at the line its message names. [What a failure
  means](#what-a-failure-means) lists each message.
- A block of the support-matrix generator must also be listed in
  `scripts/_matrix_destinations.py`, and a listed block must be in its file. Otherwise a
  block nobody lists would keep its last body for good, and a listed block that is missing
  would never be written.
- A scanner name in a generated table is checked like one in any other table. A fenced
  block inside a generated block is left out of the count of commands that nothing runs
  ([The illustrative ratchet](#the-illustrative-ratchet)), whatever it shows, because the
  freshness test holds it to its generator's output.

### The support matrices

The [support matrix](../reference/support-matrix.md) page is generated by
[`scripts/generate_support_matrices.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/generate_support_matrices.py).
It holds one table per family, the [scanners](../reference/support-matrix.md#scanners)
first, and the blocks of the pages people write hold the same rows with the columns each
page has room for. The generator names no scanner, mode, or channel. It has three parts
besides itself:

- A collector is a module `scripts/_matrix_<family>.py` that exposes `COLLECTOR`, an
  object that reads one family from the code and returns typed matrices. The generator
  finds every such module, so a new family is a new file, and a module with no
  `COLLECTOR` is refused by name.
  [`scripts/_matrix_scan.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/_matrix_scan.py)
  reads the scanners from the manifests, the operational register, and each scanner's own
  platform refusal.
- The model,
  [`scripts/_support_model.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/_support_model.py),
  defines a matrix: its columns (a key, a header, the views the column appears in, and
  where its values come from), its rows, and the members the rows must cover. A matrix
  whose rows are not exactly its members is refused, so a scanner added to the code cannot
  be missing from a table.
- The destinations,
  [`scripts/_matrix_destinations.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/_matrix_destinations.py),
  are plain literals: `PAGES` lists the pages written whole and `BLOCKS` lists the blocks
  filled in other pages, each with its file, block name, matrix, and view. The file holds
  no code, so the docs checks read it without importing anything.

What a cell may say:

- A state cell is one phrase from a closed list, `VOCABULARY` in the model: for example
  `yes`, `provisioned`, `no asset`, `refused: <reason>`, `off by default`,
  `package-defined (not declared)`, and `not measured`. A cell outside the list is
  refused, and so is a column whose header says it holds defaults, because the docs checks
  would read the table as one of option defaults. Write what the column says, such as
  Loads on its own.
- A cell that shows an `ash` command is refused unless the model read the command from
  the CLI, so a renamed command fails the generator instead of leaving old text behind.
- A per-OS cell never reads the host. A refusal comes from the support register: the
  row that skips the scanner on that operating system, looked up by the scanner's class
  and the operating system the cell is for, so the page has the same bytes whether it is
  regenerated on Linux, macOS, or Windows. A scanner that decides for itself, in an
  override of `unsupported_platform_reason`, would put a refusal where the page cannot
  see it, so a test requires that no scanner ASH ships overrides it.
- Each family declares two views of its columns: the README view holds the summary
  columns, and the docs view holds the detail columns. A column can sit in one view or
  in both: Operating systems, for example, groups the six platform cells and sits in the
  README view only. A family with one view only is refused.
  A README block holds at most six columns and sixteen rows. The row limit is waived only
  for a destination declared both `row_cap_exempt` and `collapsed`, and the element that
  collapses it is written by hand, so the generator cannot check it.

To change the support matrix, run `uv run python scripts/generate_support_matrices.py`.
It writes the page and every registered block, and prints each file it wrote and how long
the run took. `generate_support_matrices.py --check` writes nothing, prints a diff for
each page or block that is stale, and exits 1. The `lint` job runs it as one step beside
the freshness and wrapper-table steps. `generate_support_matrices.py --self-test` plants
each defect the generator exists to refuse (a cell outside the list, a family with one
view, `ash` text nobody read from the CLI, a collector with no `COLLECTOR`, a hand edit
inside a block, a deleted end marker, a block nobody registered) and requires each to be
refused. It reads no ASH, so it runs anywhere.

`scripts/verify_docs_freshness.py` runs the same self-test, then holds the committed page
to a second inventory of the scanners, read from the config models and not from the
manifests the matrix is built from. A renderer that drops a row fails there even though
the generator's own check would render the same page. The page is a golden page, so the
commit that regenerates it carries a `Snapshot-Update:` trailer that says why.

### Adding a scanner or changing its tier

A scanner has a row once its manifest is registered and its class declares the facets the
registry requires. No list in the generator names a scanner. The pull request that admits
a scanner runs the generator and commits the page, because the `lint` job's check fails
until it does, and a pull request that admits several scanners runs it once. Promoting a
scanner is the one-line tier edit in its manifest, and its row moves to the new group the
next time the generator runs. A scanner that refuses a platform declares the refusal
as a row in the support register, on the `support` field of its platforms facet; the
platform hook answers with that row's reason, and the scanner's row then shows the
refusal for that operating system without anyone writing it into a table. The scanner's
name links to its own page when `scanner_page` in
[`scripts/generate_scanner_reference.py`](https://github.com/awslabs/automated-security-helper/blob/main/scripts/generate_scanner_reference.py)
finds one.
