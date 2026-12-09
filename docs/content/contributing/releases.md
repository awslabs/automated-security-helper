# Releases and versions

ASH versions come from commit messages. [commitizen](https://commitizen-tools.github.io/commitizen/)
reads the subjects on `main` since the last tag, picks the next version, writes the
changelog entry, and rewrites the files that pin the version. A release is a git tag
and a GitHub Release: nothing is published to PyPI or to a container registry, so users
install ASH from a git URL at a tag (see [Install ASH](../how-to/install.md)). This page
explains each piece, for contributors who need to know what their commit message does
and for maintainers who cut releases.

## Where the version is kept

The version is `version` in the `[tool.commitizen]` table of `pyproject.toml`.
`[project] version` holds the same value: commitizen rewrites both, and
`tests/unit/test_agent_plugin_ash_version.py` fails if they differ. To print it:

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
uv run cz version --project
```

An installed ASH reports the version in its package metadata with `ash --version`.

Other files pin an ASH tag that users install from: the Homebrew formula, the sources
of the agent plugins, the install commands in the README and in these docs, the ASH
version that each deployment target in `deploy/` installs when none is given, and the
CodeBuild example in `examples/`. Each is kept current in one of two ways:

- It is listed in `version_files` under `[tool.commitizen]`, and `cz bump` rewrites the
  version in it. The release runs `cz bump --check-consistency`, so a listed file that
  does not contain the current version fails the release before anything is tagged.
  After the rewrite, a `pre_bump_hooks` entry rebuilds the generated agent plugin trees
  so they land in the same commit.
- It is a template. See [Version-pinned pages](#version-pinned-pages).

`tests/unit/test_agent_plugin_ash_version.py` also walks the whole tree for install
references to this repository, such as `automated-security-helper.git@v<version>`, and
fails when one names a version other than the current one. So a new page that pins a
release has to be a template or be listed in `version_files`, or the unit suite fails
at the next release. A floating `@v3` and a `{{VERSION}}` placeholder are not version
pins and pass.

## How the next version is chosen

commitizen reads the subject of each commit on `main` since the last release tag, and
the `BREAKING CHANGE:` footers in their bodies. Pull requests are squash-merged, so each
pull request is one commit (see
[Commit messages and pull request titles](index.md#commit-messages-and-pull-request-titles)).
The largest increment wins:

| Commit | Increment |
|--------|-----------|
| a `!` before the colon, or a `BREAKING CHANGE:` footer | major |
| `feat` | minor |
| `fix`, `refactor`, `perf` | patch |
| any other type | none |

If every commit since the last tag has a type with no increment, there is nothing to
release: `cz bump` exits with code 21, and the release job fails.

### The release line

`main` carries breaking commits that ship in 3.x, because 4.0.0 is reserved for later
packaging work. The `RELEASE_LINE` value at the top of
`.github/workflows/ash-create-release.yml` controls this. It is committed in the file
rather than offered as an input when the workflow runs, so the line a release lands on
is decided in reviewed history.

- `3.x`, the current value: when commitizen detects a major increment, the workflow
  bumps the minor version instead, and its log and run summary name every breaking
  commit it overrode. Patch and minor increments pass through unchanged. The workflow
  refuses to run if the current version is not 3.x, and fails if the bump would leave
  3.x.
- `auto`: commitizen's own choice, so a breaking change produces a major version. To
  release 4.0.0, the change that lands v4 sets `RELEASE_LINE` to `auto`. Once the version
  is 4.x, `3.x` refuses to run, so a value left at `3.x` fails rather than capping 4.x.

The commits themselves are not rewritten, so their breaking-change notes still appear
in the changelog. A release whose version understates what it changes carries
hand-written notes in `.github/release-notes/<tag>.md`. For example,
`.github/release-notes/v3.8.0.md` lists the behavior changes that 3.8.0 ships as a minor
release, with their opt-outs.

To preview a bump locally, without changing anything:

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
uv run cz bump --dry-run --changelog --increment MINOR   # what RELEASE_LINE 3.x does when it caps a major
uv run cz bump --dry-run --changelog                     # what RELEASE_LINE auto does
```

The preview shows the curated notes for the next tag, but not the hand-written
`## Unreleased` notes: the release workflow moves those into the release notes file only
when it runs, as described below.

## What the changelog contains

Each release's entry in `CHANGELOG.md` has three parts, in this order:

1. The curated notes from `.github/release-notes/<tag>.md`, when that file exists. The
   changelog template, `.github/changelog/CHANGELOG.md.j2`, includes it under the
   version heading.
2. Hand-written notes. Contributors describe user-visible changes under
   `## Unreleased` at the top of `CHANGELOG.md`. commitizen would replace that section
   with the generated entry, so before it bumps, the release workflow moves the
   section's text into `.github/release-notes/<next tag>.md`, after any curated notes,
   and removes the section. That file is read as a Jinja template, so the release fails
   if the section contains `{{`, `{%`, or `{#`.
3. The generated sections: BREAKING CHANGE, with the text of each `BREAKING CHANGE:`
   footer, then Feat, Fix, Refactor, and Perf, with one line per commit and its scope in
   bold. A commit marked with `!` is listed under its own type, or with no heading when
   its type has none.

Commits of every other type are left out unless they are marked breaking. That includes
dependency updates, which Dependabot titles `build:` or `ci:`, and changes to CI and
tests.

## How a release is cut

A maintainer runs **Actions > ASH - Create Release > Run workflow**. The workflow:

1. applies the release line, and folds the `## Unreleased` notes into the release notes;
2. runs `cz bump --changelog --check-consistency`, which sets the new version, rewrites
   the `version_files`, rebuilds the agent plugin trees, writes the changelog entry, and
   commits all of it as `bump: version <old> → <new>`;
3. renders the version-pinned pages from their templates and regenerates the JSON
   schemas;
4. smoke-tests the result (`ash --help`, `ash config validate`, and one unit test file);
5. commits the rest as `chore(release): <old> -> <new>` on the branch `release/v<new>`,
   pushes it, and opens a pull request with that title.

The release pull request goes through the same checks and review as any other. The
release that first reads a new spelling of a command needs one more commit on the release
branch before those checks pass: see
[When a release changes command spellings](#when-a-release-changes-command-spellings).
When the pull request merges, the "ASH - Tag and Publish Release" workflow, which reacts
to a merged pull request whose title starts with `chore(release):`, does the rest:

- It checks that the curated release notes, if any, are in the changelog entry, and
  refuses to publish otherwise.
- It creates the tag `v<version>` and a GitHub Release at the head of `main`, with the
  version's changelog entry followed by GitHub's generated notes.

It no longer moves a floating major tag: floating tags are retired (see [Tags](#tags)).

It does not start the docs workflow. See [The documentation site](#the-documentation-site)
for how a release's docs version is published.

### When a release changes command spellings

`cz bump` rewrites the release number in each file of `version_files`, but not the
commands a file shows beside it. A template needs nothing more: step 3 renders it for the
new release, and `render` writes that release's command spellings (see
[Version-pinned pages](#version-pinned-pages)). A file in `version_files` that is not a
template keeps the spellings it had, and the unit tests hold it to the spellings of the
release it pins now.

Most releases leave the spellings alone and need nothing more. The first release that
reads `ash scan fs`, `ash scan workspace`, every command under `ash results`,
`ash container build`, `--only-scanners` and `--add-scanners` is 3.9.0, so its release
pull request fails those tests until three groups of files use them:

- `docs/content/index.md`;
- the two blocks of `docs/content/docs/plugins/alpha/trivy-plugin.md` that install ASH
  from a release tag;
- the agent plugin sources, `_base/` and `templates/` under
  `ash-agent-plugins/agentic-coding/transpiler/`.

After `cz bump` has moved the pins, on the branch `release/v<new>` that the workflow
pushed:

1. Move the commands in those files to the spellings of the new release.
   [Migrate to scan subjects](../how-to/migrate-to-scan-subjects.md) lists each earlier
   spelling beside its replacement. `tests/unit/test_docs_no_legacy_spellings.py` and
   `tests/unit/test_agent_plugin_scan_spellings.py` name each line that still has one.
2. Rebuild the generated agent plugin trees with
   `uv run --project ash-agent-plugins/agentic-coding/transpiler agentic-plugins build`,
   the command `pre_bump_hooks` runs. `cz bump` rebuilt them before the sources changed.
3. Commit the files and the rebuilt trees to the branch, and push it.

### The release App

A pull request opened with the workflow's `GITHUB_TOKEN` does not start its own required checks
("ash / SAST, SCA, and IaC Scan", `Validate PR title`, `required-checks`):
GitHub creates the runs in an approval-required state, and a maintainer with write
access has to select **Approve workflows to run** in the pull request's merge box. The
release pull request says so in its description when that happens. To have the checks
start on their own, the workflow opens the pull request with a GitHub App token instead.
A repository admin sets that up once:

- A GitHub App owned by the organization, with no webhook and no callback URL.
- Its only repository permission is **Pull requests: Read and write**; GitHub adds
  metadata read. No Contents permission: the branch push stays on `GITHUB_TOKEN`, and
  the App only opens the pull request. The workflow requests exactly
  `pull-requests: write` when it mints the token, so the mint fails if the App lacks
  it.
- The App installed on this repository only.
- Two repository secrets under **Settings > Secrets and variables > Actions**:
  `RELEASE_APP_CLIENT_ID`, the App's Client ID (not the numeric App ID), and
  `RELEASE_APP_PRIVATE_KEY`, the full contents of a private key's `.pem` file.

The workflow uses the App only when both secrets are set. With one or neither, it logs a
warning and falls back to `GITHUB_TOKEN`. With both set, a misconfigured App (not
installed, wrong permission, or bad key) fails the job at the token step, before anything
is bumped or pushed, rather than falling back. A working setup shows the
**Mint a GitHub App token** step running, the App as the pull request's author, and the
checks starting without an approval banner.

## Tags

Every release has an exact tag, `v<version>`, which the release workflows create once and
never move. To install the same ASH every time, pin a git URL or a GitHub Actions
reference to an exact tag, or to a commit SHA, which cannot move at all.

Floating major tags are retired. The `v3` tag used to be moved to the newest 3.x
release by the tag workflow; it is now frozen at v3.8.0 and will not move again, and
no floating tag is created for v4 or later majors. A reference to `@v3` still
resolves, to v3.8.0, so existing consumers keep working, but it never picks up a
newer release: pin a release tag, from the GitHub releases page, instead. Moving the
frozen tag again, were that ever decided, is a maintainer's by-hand ref update
through the GitHub API; no workflow touches it.

The tag workflow only tags `main`. A patch release for an older version is built on a
branch from that version's tag, outside the workflow: 3.7.1, for example, was built on
3.7.0, and its tag is not in `main`'s history. Until its bump is brought
back to `main`, the version that `main` reports is lower than the newest tag and `main`'s
`CHANGELOG.md` has no entry for it; 3.7.1's bump, changelog entry and install pins were
brought back after the fact, so that an install of `main` reports the newest release.
Do that for any later patch release too: bump `main` to the patch version with
`cz bump <version> --version-files-only --check-consistency` (the tag already exists),
copy the tag's `CHANGELOG.md` entry, rerun `generate` below, and commit.

## The documentation site

The site is versioned. Each push to `main` publishes the version `main`. A release
tag does not publish anything by itself. The docs workflow, run by hand on a release
tag, publishes a version named after the release: `v3.8.0` publishes `3.8.0`.
The newest release also moves the `latest` alias, which is where the site root and
search engines send readers, so a release changes what most readers see. A patch
release for an older line, built outside the workflow as described under
[Tags](#tags), publishes its version when the docs workflow is run on its tag, if the
tagged commit carries the current workflow, and leaves `latest` where it is. A tag
runs the workflow file of the commit it points at, so what a tag push does depends on
that commit: on one that carries the current workflow it publishes nothing, the
frozen `v3` major tag included, and on one that carries the old workflow it replaces
the whole site, as the end of this section describes. How the versions are built and
checked is in [Testing the documentation](documentation.md#versioned-docs).

A tag that the tag workflow creates is created with `GITHUB_TOKEN`, and a push made with
that token starts no workflow, so the docs workflow never runs on it, and the tag
workflow does not start it. To publish a release's docs version, or to publish it again
if the version is missing, run the docs workflow from **Actions > Docs Deploy > Run
workflow**, choosing the release tag as the ref. Running it on `main` publishes `main`
again.

A tag pushed by hand runs the docs workflow as it is at the tagged commit. For a tag on
a commit from before the site was versioned, that is the old workflow, whose
`mkdocs gh-deploy --force` force-pushes a single unversioned build as a commit with no
parent, so every published version disappears from `gh-pages` along with its history.
That applies to any tag pushed by hand, or moved, while it points at such a commit, and
to a patch release built on a release from before versioning. A tag push on 2026-11-12
did this.

Never push or move a tag onto a commit whose `ash-repo-docs.yml` runs `gh-deploy` in a
job that a tag push starts. Every release tag from v3.1.1 through v3.7.1 names such a
commit, 37 in all:

| Tag | Commit |
|-----|--------|
| v3.1.1 | `70b73dba8c9a40f9d5046c0a86e6201b7e399536` |
| v3.1.2 | `e73de85c1db7f443276370c4a6f7501815756780` |
| v3.1.3 | `bf1685b0084e8ffb19b6c750fbc3322d9677175e` |
| v3.1.4 | `692954641876c6358aa54af4e9dc54c872952743` |
| v3.1.5 | `726729568918f2b9a64845cb4ec24e7f2e11ea2e` |
| v3.1.6 | `e7d6b7c6787fc9e895e406b4d0102b224e4de060` |
| v3.1.7 | `ae0e0b4ffbaa21f6fdeb089cac94ab27b6da84bb` |
| v3.1.8 | `4ce2c3aa1ceeb547106018171369fc30e1806dbb` |
| v3.1.9 | `822d93502e0cd11c0bb4e57286c196aab465ad91` |
| v3.1.10 | `cc5b6a957bfc4fc3b847b531c7e07858ac332e96` |
| v3.1.11 | `9a5852b9f8e684bdabca7818b9b9dc15f414748e` |
| v3.1.12 | `c0ef68512fb4935c20b4356f303063d2f0ed4a31` |
| v3.1.13 | `e4dc5060c4455d07d304b7be19f6a36473750d21` |
| v3.2.0 | `bfc5a160220c3ed80ac6f794eaa11f3b43e36c7a` |
| v3.2.1 | `b4b64ac2391ea9b10f566b13fb3fc61f00d17134` |
| v3.2.2 | `65ac41970da8207d4457aeada0ba27065aaf43a8` |
| v3.2.3 | `82c7daf64ddbe2f0993591bb49fc5a977842a2df` |
| v3.2.4 | `ccf712420ec4fc1f20da445236544cce6e900f2e` |
| v3.2.5 | `968c5f8ce337499577f97e62afcf66c0a2bb9a84` |
| v3.2.6 | `1dca6b3d10ff274115a159d869bdff8b98624b62` |
| v3.2.7 | `f4a061db030b8b0a8cb4370e9bfe82f1b59cfc62` |
| v3.3.0 | `db71e64459de4435a7ac6b79fd0555b860dab19e` |
| v3.4.0 | `f7d3ca4e8028c05189b952be19d854fd30c7468a` |
| v3.5.0 | `b5d2f382794cf1d9df6f1f47abeec684c7f393a0` |
| v3.5.1 | `50e5704122ea099577d41bfb0d9fca0a45c29509` |
| v3.5.2 | `38f631af37628a48de6730f9fb07e32db2260717` |
| v3.5.3 | `aff1f55fc208fa18aa3e7e5aae1f54bbb771593f` |
| v3.5.4 | `ea5c6ad87d41ea7e0595a254cb80f7a7ee9b6020` |
| v3.5.5 | `9891c465602507d7b698c336a4968c643d00d2fa` |
| v3.5.6 | `b8c8fbead9cb6698434fa4af04f29941ea4ae947` |
| v3.5.7 | `11a0768011e4ae035bf2de9d5d46732932a96bc7` |
| v3.5.8 | `77c85f2801123196689eddb6509d8bf0789bd833` |
| v3.5.9 | `60d2a8c1be4a57211925d127be1699b6a609bc60` |
| v3.6.0 | `beae9ff74ebc5a0bbb0c865ba8269ad5f2350334` |
| v3.6.1 | `fa134b79ab492f5525d3375e7486b4d70395e90e` |
| v3.7.0 | `3a86cc996027b94d1e88aa3aea65021b9f02a265` |
| v3.7.1 | `af1206aff596f1288ad066828058b3011de2a998` |

A tag on any other commit that carries the same workflow shape is covered by the same
rule, a commit of `main` from before the docs moved to mike among them. A change to the
workflow on `main` cannot reach any of these commits. A ruleset on `gh-pages` that refuses
non-fast-forward updates and deletion is the repository setting that catches such a
push, since the versioned deploy only ever fast-forwards the branch. The maintainers
configure that ruleset in the repository settings; nothing here sets it up, and this
page does not assume it is in place.

To bring back versions that such a push removed, run the docs workflow again on `main`
and on each release tag whose commit carries the current workflow, in any order:
whichever release is newest takes `latest`. That run cannot publish a tag that carries
the old workflow, such as v3.7.1, because the old file starts no job on a manual run.
Publish that version with the deploy script instead, from a checkout of a commit that
has `scripts/docs_versions.py`, by running
`uv run python scripts/docs_versions.py deploy --ref refs/tags/v3.7.1 --push`.

The ref only names the version, so the pages are those of the checkout: the version
shows the docs of the commit checked out, which for an old release is not the tagged
commit. The script publishes with mike, pushes `gh-pages` without force, and publishes
nothing for a ref that is neither `main` nor a release tag.

## Version-pinned pages

A page that shows an install command pinned to the current release is generated from a
template. The template has the same name plus `.template` (for example
`README.md.template`), and the rendered page is committed beside it. A template has two
placeholders:

- `{{VERSION}}` is the ref an install command uses, written after a `v` where the command
  names a tag: `@v{{VERSION}}`, `rev: v{{VERSION}}`.
- `{{RELEASE}}` is the current release number, for text that needs the number itself:
  what `ash --version` prints, the release that this repository's generated files pin, a
  release named in a table.

Both render as the release version at a release, so the committed page shows the same
number in both places. They differ only on the docs site's `main` version, described
below.

A template writes each command as the newest release spells it: `ash scan fs`,
`ash scan workspace`, `ash results report`, `ash results merge`, `ash results inspect`,
`ash container build` and the options `--only-scanners` and `--add-scanners`. A page
shows the commands of the release it pins,
so `render` respells them when it renders a template for a release before 3.9. It writes
the spellings that release reads into the code of the page, the fenced blocks and the
inline code spans, and leaves the prose around the code as the template wrote it. A
render for 3.9 or a later release leaves the commands as the template writes them. A
render for any release also leaves out the text of each
[release section](#release-sections) that release is not in, and every marker line. Two
commands have no earlier spelling to write: `ash results diff` and `ash results trend` do
not exist before 3.9, at the top level or under `ash results`. A page that pins an earlier
release cannot name them, and the spelling tests fail on one that does.

`scripts/version_template_manager.py generate` renders the template of each file listed
in its `target_files` over that file. The release workflow runs it after the bump. Run
it with `uv run`, which reinstalls the project after a version change: the script takes
the version from the installed package's metadata before it looks at `pyproject.toml`.

<!-- doctest: illustrative reason="runs in a checkout of this repository" -->
```bash
uv run python scripts/version_template_manager.py list       # the templates it renders
uv run python scripts/version_template_manager.py generate   # render them over their pages
```

The docs site renders these templates as well, through the mkdocs hook
`docs/hooks/install_refs.py`. When it builds a release's docs it renders them with that
release's version, which gives the committed page. Every other build, the `main`
version's and `mkdocs serve`'s included, shows the committed pages, whose install
commands pin the current release: the `main` docs describe unreleased code, but their
reader is advised to install the latest release, not `main`. The hook still fails a
`main` build whose version-pinned page has no template, so a deleted template is caught
on the next push to `main` rather than at the next release.

So write every sentence around `{{VERSION}}` to read correctly with either a release or
`main` in its place ("installs ASH `v{{VERSION}}`", not "installs the `v{{VERSION}}`
release"), and use `{{RELEASE}}` only where the number has to stay a release number. Never
write `{{RELEASE}}` as the ref of an install command, in any of the forms
`scripts/version_template_manager.py` lists in `INSTALL_REF_FORMS` (`@v`, `--branch v`,
`rev: v`, `refs/tags/v`, a flake ref, `--ash-revision-to-install v`, `ash-version: v`): the
`main` version would then install a release. The docs checks report one anywhere except
a table row or a `text` block, which may name the release because neither is a command a
reader runs.

Edit the template, not the rendered page: `generate` overwrites the page, so an edit made
only to the page is lost at the next release. `tests/unit/test_version_template_round_trip.py`
renders every template with the current version on each pull request and fails when the
result differs from the committed page, so the two cannot drift in the meantime. To add a
templated page, add it to `target_files`, write its `.template` file with `{{VERSION}}` and,
where it needs one, `{{RELEASE}}`, render it with `generate`, and commit both files. The
round-trip test also fails when a rendered template still contains something shaped like
a placeholder, such as a misspelled `{{RELASE}}`. Avoid the script's `convert` action. For
each file in `target_files` that has no template and pins ASH, it writes one from the
rendered page, and turns every version reference it finds into the placeholder, including
deliberately older ones. It keeps a template that exists unless it is run as
`convert --overwrite`, and even then it replaces one only when the template it writes
renders back to the page, and never one that holds a release marker: a page holds the text
of one release only, so the template written from it would lose the others. It names the
template and the line of its first marker, and the run fails. It does not replace a
template either when rendering it for the release the page pins writes older spellings
of its commands: a page for a release before 3.9 holds the older spellings, so the
template written from it would lose the newer ones. It leaves such a template as it is
when the template already renders to the page, and when it does not, it names the
template and the run fails. Nor does it replace a template that holds a `{{RELEASE}}` or a
`{{VERSION}}` that the template it writes would lack. A page holds the release as a plain
number, and the version too wherever no install pin names it, so the template written from
the page would hold the number where the placeholder stood. It names the placeholder and
the template line that holds it, and the run fails.

`scripts/version_bump.py` and `scripts/build_integration.py` are not part of the release
process. `version_bump.py set` writes the same version into both `version =` lines of
`pyproject.toml`, `[project]` and `[tool.commitizen]`, and regenerates the templated pages;
it is a local helper, and the release process bumps with commitizen instead.

### Release sections

A sentence can be true for some releases only, such as one that names an option a release
before 3.9 does not have. `render` never rewrites prose, so the template gives such text
to the releases it is true for with a release section: an HTML comment alone on its line
before the text, and another after it.

```markdown
<!-- release: since 3.9.0 -->
text for 3.9.0 and every later release
<!-- release: end -->
<!-- release: before 3.9.0 -->
text for every release before 3.9.0
<!-- release: end -->
```

`<!-- release: since X.Y.Z -->` opens a section kept on the page of release X.Y.Z and of
every later release, `<!-- release: before X.Y.Z -->` opens one kept on the page of every
earlier release, and `<!-- release: end -->` closes the section that is open. A render
leaves out the text of every section the release it renders for is not in, and every
marker line, so no page carries one. A version that does not start with a release number,
such as a branch name, reads the `since` sections and not the `before` ones. A marker
inside a fenced block is code: it is kept on every page, and it neither opens nor closes a
section.

`render` refuses a template whose sections it cannot read, naming the line to fix: a line
that starts an HTML comment with the word `release` but is not one of the three markers
alone on its line, a section opened inside another, an end marker with no section open,
and a section that is never closed. `generate` then names the template as one it could not
render, leaves its page as it was, and exits with status 1.
