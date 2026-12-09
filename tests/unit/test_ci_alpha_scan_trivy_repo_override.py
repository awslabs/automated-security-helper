"""Every alpha self-scan the CI action starts turns trivy-repo's Terraform checks on.

trivy-repo leaves its Terraform checks out of a scan unless the operator turns them
on, and a config file inside the scanned tree cannot turn them on. The alpha legs of
this repository's own CI scan the checkout with .ash/.ash_alpha_plugins.yaml, which
is such a file, so each of those scans sets
scanners.trivy-repo.options.fetch_terraform_modules=true on its command line with
--config-overrides. A scan that lost the override would stop checking the Terraform
under deploy/, and nothing else would report it.

.github/actions/run-scan-test/action.yml starts the alpha scan in six places: the
Python container build, the Python local run in PowerShell and in bash, the
PowerShell wrapper, the bash script and the sh helper. This test reads that file and
checks that each of the six names the override once. It starts no scan and no
process; it only reads the file.
"""

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
ACTION = REPO_ROOT / ".github" / "actions" / "run-scan-test" / "action.yml"

#: The setting every alpha scan names, and the argument that carries it.
OPTION = "scanners.trivy-repo.options.fetch_terraform_modules=true"
OVERRIDE = f"--config-overrides {OPTION}"

#: How a scan line starts once its indentation is stripped: `ash` for the Python
#: container and local runs, `./ash` for the bash script, `Invoke-ASH` for the
#: PowerShell wrapper and `invoke-ash` for the sh helper.
SCAN_STARTS = ("ash ", "./ash ", "Invoke-ASH ", "invoke-ash ")


@pytest.mark.unit
def test_every_alpha_self_scan_turns_the_trivy_repo_terraform_checks_on():
    """Each alpha scan the run-scan-test action starts passes the override once.

    A scan is a line that names the alpha config and starts with an ash command,
    apart from `ash config validate` and `ash dependencies install`. The filter is
    the one in tests/unit/config/test_off_host_plugin_modules_from_repo_config.py,
    which checks --ash-plugin-modules on the same lines, with `invoke-ash` added to
    the starts for the sh helper. The count is pinned, so a scan added or lost fails
    here instead of going unchecked.
    """
    action = ACTION.read_text(encoding="utf-8")
    scans = [
        line
        for line in action.splitlines()
        if ".ash_alpha_plugins.yaml" in line
        and line.lstrip().startswith(SCAN_STARTS)
        and " config validate " not in line
        and " dependencies install" not in line
    ]

    assert len(scans) == 6, f"expected 6 alpha scans, found {len(scans)}: {scans}"
    for line in scans:
        assert line.count(OVERRIDE) == 1, f"{OVERRIDE} must appear once in: {line}"
