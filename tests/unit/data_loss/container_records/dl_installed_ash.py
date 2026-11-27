"""A pip-installed ASH under tmp_path, with its install record under test control."""

from __future__ import annotations

from pathlib import Path
from types import ModuleType

from automated_security_helper.interactions import run_ash_container as rac

CHECKOUT_MARKERS = frozenset(
    {
        ".github",
        ".gitignore",
        ".dockerignore",
        "Dockerfile",
        "pyproject.toml",
        "NOTICE",
        "docs",
        "tests",
    }
)

#: The three outcomes a test tells apart: the record, the build-recorded revision,
#: and the release tag of the installed version.
RECORDED = "v3.6.2"
BUILT = "d" * 40
RELEASE_TAG = "v3.7.0"
COMMIT = "c" * 40


class InstalledAsh:
    def __init__(self, monkeypatch, tmp_path: Path, version: str = "3.7.0") -> None:
        checkout = Path(rac.__file__).parent.parent.parent
        real_exists = Path.exists

        def exists(path, *args, **kwargs):
            if path.parent == checkout and path.name in CHECKOUT_MARKERS:
                return False
            return real_exists(path, *args, **kwargs)

        monkeypatch.setattr(Path, "exists", exists)
        self.site_packages = tmp_path / "site-packages"
        package_dir = self.site_packages / "automated_security_helper"
        package_dir.mkdir(parents=True)
        module = ModuleType("automated_security_helper")
        module.__path__ = [package_dir.as_posix()]
        module.__version__ = version
        monkeypatch.setattr(rac, "import_module", lambda name: module)
        monkeypatch.setattr(rac, "_checkout_root", lambda: self.site_packages)
        monkeypatch.setattr(rac, "ASH_REPO_LATEST_REVISION", BUILT)
        self.dist_info = (
            self.site_packages / f"automated_security_helper-{version}.dist-info"
        )
        self.dist_info.mkdir()
        self.record_path = self.dist_info / "direct_url.json"

    def write_record(self, text: str) -> Path:
        self.record_path.write_text(text, encoding="utf-8")
        return self.record_path

    def write_record_bytes(self, data: bytes) -> Path:
        self.record_path.write_bytes(data)
        return self.record_path


def valid_record() -> dict:
    return {
        "url": "https://github.com/awslabs/automated-security-helper.git",
        "vcs_info": {
            "vcs": "git",
            "requested_revision": RECORDED,
            "commit_id": COMMIT,
        },
        "subdirectory": ".",
    }


def make_source_tree(
    tmp_path: Path, name: str = "ash-src", project: str = "automated-security-helper"
) -> Path:
    tree = tmp_path / name
    tree.mkdir()
    (tree / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    (tree / "pyproject.toml").write_text(
        f'[project]\nname = "{project}"\n', encoding="utf-8"
    )
    return tree
