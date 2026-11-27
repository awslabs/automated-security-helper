# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Policy discovery fails closed, a policy path is read as named, and a
suppression's package_path is pushed down with its path.

The module docstring of ``workspace/policy.py`` says a policy file that cannot
be read is refused, because applying no policy while the operator believes a
ceiling is in force is the fail-open outcome. Discovery used to break that rule
for an entry that exists but is not a readable regular file: a dangling link, a
link loop or a directory at a policy file name read as "no policy".

A policy path with ``..`` through a symlinked directory names one file to the
filesystem and another once the ``..`` is collapsed as text; the loader used to
collapse it and so read a file other than the one it had checked for.
"""

import logging
import os
from pathlib import Path

import pytest

from automated_security_helper.config.ash_workspace_config import (
    WorkspacePolicyConfig,
)
from automated_security_helper.core.exceptions import (
    ASHConfigInputNotPermittedError,
    WorkspaceDefinitionError,
)
from automated_security_helper.models.core import AshSuppression
from automated_security_helper.workspace.policy import (
    ProjectPolicy,
    discover_workspace_policy_file,
    load_workspace_policy,
    policy_for_project,
    refuse_package_paths_naming_no_project,
    resolve_workspace_policy,
)

pytestmark = pytest.mark.unit

POLICY_NAME = "ash-workspace.yaml"


def _symlink_or_skip(link: Path, target, target_is_directory=False) -> None:
    try:
        link.symlink_to(target, target_is_directory=target_is_directory)
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - Windows
        pytest.skip(f"symlink creation unavailable on this platform: {exc}")


def _threshold(body: str) -> str:
    return f"workspace:\n  max_severity_threshold: {body}\n"


class TestAPolicyEntryThatIsNotAFileIsRefused:
    def test_a_dangling_link_at_a_policy_name_is_refused(self, tmp_path):
        _symlink_or_skip(tmp_path / POLICY_NAME, tmp_path / "gone.yaml")

        with pytest.raises(WorkspaceDefinitionError, match="not there"):
            discover_workspace_policy_file(tmp_path)
        with pytest.raises(WorkspaceDefinitionError, match="not there"):
            resolve_workspace_policy(tmp_path)

    def test_a_directory_at_a_policy_name_is_refused(self, tmp_path):
        (tmp_path / ".ash" / POLICY_NAME).mkdir(parents=True)

        with pytest.raises(WorkspaceDefinitionError, match="directory"):
            discover_workspace_policy_file(tmp_path)

    def test_a_link_loop_at_a_policy_name_is_refused(self, tmp_path):
        link = tmp_path / POLICY_NAME
        _symlink_or_skip(link, link)

        with pytest.raises(WorkspaceDefinitionError, match="could not be examined"):
            discover_workspace_policy_file(tmp_path)

    def test_a_dangling_link_beside_a_real_policy_is_still_refused(self, tmp_path):
        """Ambiguity is refused, never ranked, and a broken entry is not an
        absence that lets the real file win."""
        (tmp_path / POLICY_NAME).write_text(_threshold("HIGH"), encoding="utf-8")
        _symlink_or_skip(tmp_path / ".ash-workspace.yaml", tmp_path / "gone.yaml")

        with pytest.raises(WorkspaceDefinitionError):
            discover_workspace_policy_file(tmp_path)

    def test_an_unsearchable_policy_directory_is_refused_not_a_traceback(
        self, tmp_path
    ):
        """Python 3.10-3.13 raised the bare PermissionError from Path.is_file();
        3.14 read the directory as holding no policy."""
        ash_dir = tmp_path / ".ash"
        ash_dir.mkdir()
        (ash_dir / POLICY_NAME).write_text(_threshold("HIGH"), encoding="utf-8")
        ash_dir.chmod(0o000)
        try:
            if os.access(ash_dir / POLICY_NAME, os.R_OK):  # pragma: no cover - root
                pytest.skip("running as a user that ignores directory permissions")
            with pytest.raises(WorkspaceDefinitionError, match="could not be examined"):
                discover_workspace_policy_file(tmp_path)
        finally:
            ash_dir.chmod(0o755)

    def test_an_absent_policy_is_still_no_policy(self, tmp_path):
        """The one non-refusal the module docstring allows."""
        assert discover_workspace_policy_file(tmp_path) is None
        assert resolve_workspace_policy(tmp_path) == (None, None)


class TestALinkToALoopOutsideTheGateIsRefusedLikeAnyOutsideTarget:
    """CPython 3.10 to 3.12 raise ``RuntimeError`` from ``Path.resolve`` for a
    symlink loop. The gate's refusal of a file outside the permitted directories
    has to be the one answer for every kind of outside target, so a loop outside
    must not be told apart (``cannot be resolved``) by the order of the calls."""

    @pytest.fixture
    def root_and_gate(self, tmp_path, monkeypatch):
        root = Path(os.path.realpath(tmp_path)) / "ws"
        (root / ".ash").mkdir(parents=True)
        elsewhere = Path(os.path.realpath(tmp_path)) / "elsewhere"
        elsewhere.mkdir()
        _symlink_or_skip(elsewhere / "a", elsewhere / "b")
        _symlink_or_skip(elsewhere / "b", elsewhere / "a")
        _symlink_or_skip(root / ".ash" / POLICY_NAME, elsewhere / "a")

        real_resolve = Path.resolve

        def resolve_as_an_older_interpreter(self, strict=False):
            if self.name == POLICY_NAME:
                raise RuntimeError(f"Symlink loop from '{self}'")
            return real_resolve(self, strict=strict)

        monkeypatch.setattr(Path, "resolve", resolve_as_an_older_interpreter)

        def permit(path) -> bool:
            # By the spelling, as the MCP gate judges the name a file is reached
            # by: the link is inside the root, the loop it leads to is not.
            return Path(os.path.abspath(path)).is_relative_to(root)

        return root, permit

    def test_discovery_refuses_it_as_outside_not_as_unresolvable(self, root_and_gate):
        root, permit = root_and_gate

        with pytest.raises(WorkspaceDefinitionError) as excinfo:
            discover_workspace_policy_file(root, permit=permit)

        assert isinstance(excinfo.value.__cause__, ASHConfigInputNotPermittedError)
        assert "outside the directories" in str(excinfo.value)
        assert "cannot be resolved" not in str(excinfo.value)

    def test_a_named_policy_is_refused_as_outside_not_as_unresolvable(
        self, root_and_gate
    ):
        root, permit = root_and_gate

        with pytest.raises(ASHConfigInputNotPermittedError) as excinfo:
            resolve_workspace_policy(
                root, explicit=root / ".ash" / POLICY_NAME, permit_base=permit
            )

        assert "outside the directories" in str(excinfo.value)
        assert "cannot be resolved" not in str(excinfo.value)


@pytest.mark.skipif(
    os.name == "nt",
    reason="the Win32 path parser collapses the link-then-dotdot spelling "
    "lexically before the filesystem sees the link, so the OS itself reads "
    "the collapsed file there",
)
class TestAPolicyPathIsReadAsNamed:
    """``ws/L/../pol.yaml`` with ``L`` a link into ``ws/elsewhere/sub`` names
    ``ws/elsewhere/pol.yaml`` to the filesystem; collapsed as text it is
    ``ws/pol.yaml``, a different file."""

    @pytest.fixture
    def two_files(self, tmp_path):
        elsewhere = tmp_path / "elsewhere"
        (elsewhere / "sub").mkdir(parents=True)
        (elsewhere / POLICY_NAME).write_text(_threshold("HIGH"), encoding="utf-8")
        (tmp_path / POLICY_NAME).write_text(_threshold("LOW"), encoding="utf-8")
        _symlink_or_skip(tmp_path / "L", elsewhere / "sub", target_is_directory=True)
        return tmp_path / "L" / ".." / POLICY_NAME

    def test_an_explicit_policy_path_reads_the_file_it_names(self, two_files):
        policy, source = resolve_workspace_policy(
            two_files.parent.parent.parent, explicit=two_files
        )

        assert policy.workspace.max_severity_threshold == "HIGH"
        assert ".." in source.parts

    def test_load_workspace_policy_reads_the_file_it_names(self, two_files):
        policy = load_workspace_policy(two_files)

        assert policy.workspace.max_severity_threshold == "HIGH"

    def test_discovery_under_a_root_spelled_through_a_link_reads_that_root(
        self, two_files
    ):
        root = two_files.parent

        discovered = discover_workspace_policy_file(root)
        policy, _ = resolve_workspace_policy(root)

        assert discovered is not None
        assert ".." in discovered.parts
        assert policy.workspace.max_severity_threshold == "HIGH"


class TestAPackagePathIsPushedDownWithThePath:
    POLICY = WorkspacePolicyConfig(
        suppressions=[
            AshSuppression(
                path="**/*.js",
                reason="vendored copy",
                package_path="api/node_modules/left-pad",
            )
        ]
    )

    def _pushed(self, prefix):
        return policy_for_project(
            self.POLICY,
            project_prefix=prefix,
            project_threshold="MEDIUM",
            project_scanners=(),
        ).suppressions

    def test_the_package_path_is_rewritten_into_the_projects_coordinates(self):
        """A finding's package_path is project-relative, so a workspace-relative
        one never matched it."""
        (pushed,) = self._pushed("api")

        assert pushed.path == "**/*.js"
        assert pushed.package_path == "node_modules/left-pad"

    def test_a_package_copy_in_another_project_drops_the_entry(self):
        assert self._pushed("web") == ()

    def test_the_drop_is_recorded_for_the_cross_project_read_not_said(self, caplog):
        """One project cannot tell a copy in a sibling (right, and inert here)
        from a value that names no project's copy. The per-project warning said
        the first was wrong, N-1 times for one correct entry; the record is read
        across the projects instead (refuse_package_paths_naming_no_project)."""
        with caplog.at_level(logging.WARNING):
            for_web = policy_for_project(
                self.POLICY,
                project_prefix="web",
                project_threshold="MEDIUM",
                project_scanners=(),
            )
            for_api = policy_for_project(
                self.POLICY,
                project_prefix="api",
                project_threshold="MEDIUM",
                project_scanners=(),
            )

        assert for_web.suppressions == ()
        assert for_web.package_paths_dropped == (1,)
        assert for_web.package_paths_applied == ()
        assert for_api.package_paths_applied == (1,)
        assert for_api.package_paths_dropped == ()
        assert not [
            record for record in caplog.records if "package_path" in record.getMessage()
        ]

    def test_the_policy_object_is_not_mutated(self):
        self._pushed("api")

        assert self.POLICY.suppressions[0].package_path == "api/node_modules/left-pad"


class TestAPackagePathNamingNoProjectIsRefusedAcrossTheProjects:
    """``node_modules/left-pad``, written relative to a project, reads as a
    top-level workspace directory that is no project once the value is pushed
    down, so the entry vanished from every project with a log line to show for
    it; the module's rule for a stated suppression that cannot apply is a
    refusal. The read is across the projects: the same drop in one project is
    right when a sibling holds the copy."""

    def _policy(self, package_path: str) -> WorkspacePolicyConfig:
        return WorkspacePolicyConfig(
            suppressions=[
                AshSuppression(
                    path="**/*.js", reason="vendored copy", package_path=package_path
                )
            ]
        )

    @staticmethod
    def _resolved(policy, *prefixes, quote_values=True):
        return [
            policy_for_project(
                policy,
                project_prefix=prefix,
                project_threshold="MEDIUM",
                project_scanners=(),
                quote_values=quote_values,
            )
            for prefix in prefixes
        ]

    def test_a_project_relative_value_is_refused_naming_the_entry(self):
        """The value is one the refusal's fixed header never quotes, and it is
        read on the entry's own line: ``'node_modules/left-pad'`` is also the
        header's example, so a refusal that stopped quoting the operator's value
        still held it."""
        policy = self._policy("vendored/zz-widget")
        resolved = self._resolved(policy, "api", "web")

        with pytest.raises(WorkspaceDefinitionError) as excinfo:
            refuse_package_paths_naming_no_project(
                policy, resolved, every_project_prefix=["api", "web"]
            )

        message = str(excinfo.value)
        assert "suppression entry 1: its package_path 'vendored/zz-widget'" in message
        assert "relative to the workspace" in message
        assert "names no project's package copy" in message

    def test_a_delivered_files_value_is_not_shown_in_the_refusal(self):
        """The refusal's header quotes two illustrative values of its own
        (``api/node_modules/left-pad`` and ``node_modules/left-pad``), so the
        client's value here is one that text does not hold; the first cut of this
        test used the header's own example and read it as a leak."""
        policy = self._policy("node_modules/acme-widget")
        resolved = self._resolved(policy, "api", "web", quote_values=False)

        with pytest.raises(WorkspaceDefinitionError) as excinfo:
            refuse_package_paths_naming_no_project(
                policy,
                resolved,
                every_project_prefix=["api", "web"],
                quote_values=False,
            )

        message = str(excinfo.value)
        assert "acme-widget" not in message
        assert "suppression entry 1" in message
        assert "an MCP client supplied the file" in message

    def test_a_value_applied_in_one_project_refuses_nothing_and_says_nothing(
        self, caplog
    ):
        policy = self._policy("api/node_modules/left-pad")
        resolved = self._resolved(policy, "api", "web", "worker")

        with caplog.at_level(logging.WARNING):
            refuse_package_paths_naming_no_project(
                policy, resolved, every_project_prefix=["api", "web", "worker"]
            )

        assert not [
            record for record in caplog.records if "package_path" in record.getMessage()
        ]

    def test_a_copy_in_a_project_this_run_skips_is_logged_once_not_refused(
        self, caplog
    ):
        """``api`` is in the plan but skipped this run, so the entry is right
        and merely inert; refusing it would block scanning a subset."""
        policy = self._policy("api/node_modules/left-pad")
        resolved = self._resolved(policy, "web", "worker")

        with caplog.at_level(logging.WARNING):
            refuse_package_paths_naming_no_project(
                policy, resolved, every_project_prefix=["api", "web", "worker"]
            )

        (record,) = [
            record for record in caplog.records if "package_path" in record.getMessage()
        ]
        message = record.getMessage()
        assert "suppression entry 1" in message
        assert "'api'" in message
        assert "skips" in message

    def test_a_copy_in_a_project_this_run_scanned_excuses_nothing(self, caplog):
        """``web`` was scanned and read the entry's ``path`` as about ``api``,
        so the copy it holds never meets the entry: the entry applies nowhere.
        The base read every project of the plan for the copy and told the
        operator the run skipped ``web``, which it did not."""
        policy = WorkspacePolicyConfig(
            suppressions=[
                AshSuppression(
                    path="api/**/*.js",
                    reason="vendored copy",
                    package_path="web/node_modules/left-pad",
                )
            ]
        )
        resolved = self._resolved(policy, "api", "web")

        with caplog.at_level(logging.WARNING):
            with pytest.raises(WorkspaceDefinitionError) as excinfo:
                refuse_package_paths_naming_no_project(
                    policy, resolved, every_project_prefix=["api", "web"]
                )

        message = str(excinfo.value)
        assert "suppression entry 1" in message
        assert "'web/node_modules/left-pad'" in message
        assert "that its path reaches" in message
        assert not [
            record for record in caplog.records if "skips" in record.getMessage()
        ]

    def test_a_one_pass_iterable_of_projects_reads_the_same_as_a_list(self, caplog):
        """The projects are read twice (the entry positions, then the prefixes
        this run scanned). Handed a generator, the second read saw nothing, so
        every prefix read as skipped and the entry that names a copy in a
        scanned project was logged as inert instead of refused."""
        policy = WorkspacePolicyConfig(
            suppressions=[
                AshSuppression(
                    path="api/**/*.js",
                    reason="vendored copy",
                    package_path="web/node_modules/left-pad",
                )
            ]
        )
        resolved = self._resolved(policy, "api", "web")

        with caplog.at_level(logging.WARNING):
            with pytest.raises(WorkspaceDefinitionError) as excinfo:
                refuse_package_paths_naming_no_project(
                    policy,
                    (project_policy for project_policy in resolved),
                    every_project_prefix=["api", "web"],
                )

        assert "suppression entry 1" in str(excinfo.value)
        assert not [
            record for record in caplog.records if "skips" in record.getMessage()
        ]

    def test_a_project_policy_without_its_prefix_cannot_be_built(self):
        """An empty default for the prefix read as "not scanned" with nothing
        to say so; the prefix is required."""
        with pytest.raises(TypeError, match="project_prefix"):
            ProjectPolicy(
                effective_threshold=None,
                threshold_tightened=False,
                suppressions=(),
                ignore_paths=(),
                policy_scanners=(),
                policy_scanners_gate=False,
            )

    def test_the_project_policy_carries_the_prefix_it_was_pushed_down_into(self):
        (api,) = self._resolved(self._policy("node_modules/left-pad"), "apps\\api")

        assert api.project_prefix == "apps/api"

    def test_an_entry_whose_path_reaches_no_project_is_left_alone(self):
        """The package_path check leaves alone an entry whose path reaches no
        project and does not judge its package_path; the entry itself is
        reported by report_entries_reaching_no_project."""
        policy = WorkspacePolicyConfig(
            suppressions=[
                AshSuppression(
                    path="lib/**/*.js",
                    reason="elsewhere",
                    package_path="node_modules/x",
                )
            ]
        )
        resolved = self._resolved(policy, "api", "web")

        refuse_package_paths_naming_no_project(
            policy, resolved, every_project_prefix=["api", "web"]
        )
