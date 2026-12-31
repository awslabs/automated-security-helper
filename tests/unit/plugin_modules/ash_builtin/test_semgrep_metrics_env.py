import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.semgrep_scanner import (
    SemgrepScanner,
    SemgrepScannerConfig,
    SemgrepScannerConfigOptions,
)


@pytest.mark.unit
@pytest.mark.parametrize(
    "configured, env_value, expected",
    [("auto", "off", "off"), ("auto", "on", "auto"), ("on", "off", "on")],
)
def test_metrics_auto_honours_semgrep_send_metrics_off(
    test_plugin_context, monkeypatch, configured, env_value, expected
):
    """``--metrics`` beats SEMGREP_SEND_METRICS, so ``auto`` must not undo an opt-out."""
    monkeypatch.setenv("SEMGREP_SEND_METRICS", env_value)
    scanner = SemgrepScanner(
        context=test_plugin_context,
        config=SemgrepScannerConfig(
            options=SemgrepScannerConfigOptions(metrics=configured)
        ),
    )
    scanner.args.extra_args = []
    scanner._process_config_options()

    values = [a.value for a in scanner.args.extra_args if a.key == "--metrics"]
    assert values == [expected]
