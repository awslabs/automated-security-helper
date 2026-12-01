# Ferret-Scan Plugin Development Guide

This document is for maintainers and developers working on the ASH Ferret-Scan plugin integration. It covers the architecture, integration points, constraints, and maintenance tasks.

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [File Structure](#file-structure)
- [Integration Features](#integration-features)
- [ASH Conventions](#ash-conventions)
- [Version Compatibility](#version-compatibility)
- [Unsupported Options](#unsupported-options)
- [Testing](#testing)
- [Documentation](#documentation)
- [Common Maintenance Tasks](#common-maintenance-tasks)
- [Gotchas and Caveats](#gotchas-and-caveats)
- [False Positive Suppression and CI](#false-positive-suppression-and-ci)
- [Bundled Config File Safety](#bundled-config-file-ferret-configyaml-safety)
- [Scanner Return Contract](#scanner-return-contract)
- [ASH Integration Registration](#ash-integration-registration)

## Architecture Overview

The ferret-scan plugin follows ASH's scanner plugin architecture:

```text
┌─────────────────────────────────────────────────────────────────┐
│                         ASH Orchestrator                         │
└─────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│                    ScannerPluginBase (base class)                │
│  - Provides: _pre_scan, _post_scan, _run_subprocess, etc.       │
│  - Handles: results directory, logging, error handling          │
└─────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│                    FerretScanScanner (this plugin)               │
│  - Implements: scan(), validate_plugin_dependencies()           │
│  - Handles: config processing, version checking, SARIF output   │
└─────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│                    ferret-scan CLI (external tool)               │
│  - Invoked via subprocess                                        │
│  - Output: SARIF format to file                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Trust Boundaries

The primary trust boundary is between the ASH plugin (which validates config and
constructs arguments) and the ferret-scan binary (which is an external subprocess).
The plugin trusts ferret-scan's SARIF output and validates it through Pydantic.

```text
┌─────────────────────────────────────────────────────┐
│  ASH Process (trusted)                              │
│  ┌───────────────────────────────────────────────┐  │
│  │  Ferret Plugin (trusted)                      │  │
│  │  - Config validation (Pydantic)               │  │
│  │  - Unsupported options guard                  │  │
│  │  - Argument construction (list, no shell)     │  │
│  │  - SARIF parsing + validation                 │  │
│  └──────────────┬────────────────────────────────┘  │
│                 │ subprocess (list args, no shell)   │
│  ┌──────────────▼────────────────────────────────┐  │
│  │  ferret-scan binary (semi-trusted)            │  │
│  │  - External tool, version-checked             │  │
│  │  - Reads config YAML (user-supplied)          │  │
│  │  - Reads target files (user-supplied)         │  │
│  │  - Writes SARIF output to file                │  │
│  └───────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

Key security properties:
- No `shell=True` anywhere in the execution path
- Unsupported options blocked before reaching subprocess
- Config file paths validated for existence before passing to ferret-scan
- `--no-color` always appended to prevent ANSI escape injection in reports
- `show_match=true` triggers a runtime WARNING about sensitive data exposure

## File Structure

```text
automated_security_helper/
└── plugin_modules/
    └── ash_ferret_plugins/
        ├── __init__.py              # Plugin registration (ASH_SCANNERS list)
        ├── ferret_scanner.py        # Main scanner implementation
        ├── ferret-config.yaml       # Default bundled configuration
        ├── README.md                # User documentation
        └── DEVELOPMENT.md           # This file (maintainer docs)

tests/
└── unit/
    └── plugin_modules/
        └── ash_ferret_plugins/
            ├── __init__.py          # Test package marker
            ├── conftest.py          # Shared test fixtures
            └── test_ferret_scanner.py  # Unit tests (66 tests)

docs/
└── content/
    └── docs/
        └── plugins/
            └── alpha/
                ├── index.md         # Alpha plugins index (update when adding)
                └── ferret-scan-plugin.md  # Full user documentation
```

## Integration Features

### 1. SARIF Output (Required by ASH)

The plugin always outputs SARIF format, which is required by ASH for result aggregation:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
self.args = ToolArgs(
    format_arg="--format",
    format_arg_value="sarif",  # Always SARIF - required by ASH
    # ... the other arguments
)
```

**Why**: ASH aggregates results from multiple scanners into a unified report. SARIF is the standard format that enables this aggregation.

### 2. Debug/Verbose Handling

Bare `debug` and `verbose` options are blocked to avoid confusion with ASH's own
`--debug`/`--verbose` flags. Instead, use `ferret_debug` and `ferret_verbose` to
control ferret-scan's own log output independently of ASH logging.

- `ferret_debug: true` → passes `--debug` to ferret-scan (shows preprocessing and validation flow)
- `ferret_verbose: true` → passes `--verbose` to ferret-scan (shows detailed finding info)

**Why the prefix**: ASH's logger level is always TRACE (5). Actual filtering happens at the
RichHandler (console) level, so ASH's `--debug`/`--verbose` flags don't propagate to plugins.
The `ferret_` prefix makes it explicit that these control the ferret-scan binary, not ASH.

### 3. Version Compatibility Checking

The plugin validates ferret-scan version compatibility during dependency validation:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
# Version constants (update when ferret-scan releases breaking changes)
MIN_SUPPORTED_VERSION = "2.4.5"
MAX_SUPPORTED_VERSION = "2.7.0"
DEFAULT_VERSION_CONSTRAINT = f">={MIN_SUPPORTED_VERSION},<{MAX_SUPPORTED_VERSION}"
RECOMMENDED_VERSION = "2.5.3"
```

`DEFAULT_VERSION_CONSTRAINT` is derived from the two bounds, so moving the window is
a two-constant edit. CI (`.github/actions/run-scan-test/action.yml`) imports it rather
than restating it.

**What 2.5.x changed that the plugin had to absorb** (verified by running ASH against
the same fixtures with the 2.4.5 and 2.5.2 binaries):
- SARIF locations became base-relative (ferret-scan #720): `{"uri": "src/x.py",
  "uriBaseId": "%SRCROOT%"}` plus `run.originalUriBaseIds`, where 2.4.x wrote absolute
  `file://` URIs. ASH does not carry `originalUriBaseIds` into its aggregated SARIF, so
  the plugin resolves these back to absolute URIs (`_resolve_sarif_uri_base_ids`)
  before validation. Both lines then produce identical paths in every ASH report.
- `ferret-scan --exclude` stopped matching raw substrings (see section 9). The same ASH ignore
  paths now exclude what they say and nothing more.
- Detector changes only narrowed results on the fixtures: 2.5.2 drops 9 PHONE false
  positives on card numbers and IBANs and adds nothing. The flag surface ASH uses and
  the `--help checks` list are unchanged; every `confidence_levels` value is accepted.

**What 2.6.0 changed, as it touches this plugin** (verified 2026-11-10 against the
v2.5.3→v2.6.0 source diff and a live 2.6.0 run through the plugin's invocation
path — `%SRCROOT%` SARIF shape, escaped-glob `ferret-scan --exclude`, exit 0
with findings, exit 3 under `ferret-scan --fail-on-incomplete`):
- Nothing on the plugin's surface broke. 2.6.0's breaking changes (redaction
  audit log failures exit 1, `ferret-scan --stdin` validation,
  native-suppression strict loader and hash v5) all sit on paths the plugin
  never uses.
- The list flags (`ferret-scan --checks`, `ferret-scan --confidence`,
  `ferret-scan --exclude`, `ferret-scan --disable-ip-types`,
  `ferret-scan --validator-budget`) became repeatable; one comma-joined
  occurrence, which is what the plugin passes, is unchanged.
- `ferret-scan --disable-ip-types` now outranks a profile's `disabled_types` in
  file mode (ferret-scan #887). A config combining `profile` with
  `disable_ip_types` can report differently than on 2.5.x — in the documented
  direction.
- New detector coverage (UK NHS/CHI under `MEDICAL_ID`, GB/Ontario/Quebec under
  `DRIVERS_LICENSE`, ITINs under `SSN`, card track data at 100 HIGH under
  `CREDIT_CARD`, lowercase passports, widened `PHONE` spans, labelled DOBs) adds
  findings; `--help checks` names are unchanged. Expect previously clean scans
  to surface new findings after the upgrade.
- `RECOMMENDED_VERSION` stays 2.5.3 until 2.6.0 has the full fixture-matrix pass
  the 2.5.x line had; record that pass here when it runs.

Independently of version, ferret-scan enters pre-commit mode from environment
variables alone (`PRE_COMMIT=1`, and before 2.5.2 also `PRE_COMMIT_HOME`), which makes a
scan with findings exit 1 and narrows the profile. ASH runs under pre-commit through
its own hook, so the plugin always passes `FERRET_PRECOMMIT=0`
(`FERRET_SUBPROCESS_ENV_OVERRIDES`).

**Behavior**:
- Version check runs during `validate_plugin_dependencies()`
- Incompatible versions log a warning but don't block execution
- Users can bypass with `skip_version_check: true` in config

### 4. Config File Discovery

The plugin searches for ferret-scan config files in this order:

1. Explicitly specified via `config_file` option
2. Auto-discovery in source directory:
   - `ferret.yaml`, `ferret.yml`
   - `.ferret.yaml`, `.ferret.yml`
   - `.ash/ferret.yaml`, `.ash/ferret-scan.yaml`
3. Default config bundled with plugin (`ferret-config.yaml`)

### 5. Unsupported Options Validation

A Pydantic model validator prevents use of incompatible options:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
UNSUPPORTED_FERRET_OPTIONS = {
    "format": "ASH requires SARIF format...",
    "debug": "Use 'ferret_debug: true' instead...",
    "verbose": "Use 'ferret_verbose: true' instead...",
    # ... more options
}


@model_validator(mode="before")
@classmethod
def validate_no_unsupported_options(cls, data: Any) -> Any:
    """Validate that no unsupported options are being used."""
    if isinstance(data, dict):
        for key in data.keys():
            normalized_key = key.lower().replace("-", "_")
            if normalized_key in UNSUPPORTED_FERRET_OPTIONS:
                raise ValueError(f"Unsupported option '{key}'...")
    return data
```

## ASH Conventions

### Hardcoded by Plugin (Do NOT configure at plugin level)

| Feature | Plugin Behavior |
|---------|-----------------|
| Output format | Always SARIF (hardcoded via `--format sarif`) |
| Color output | Always `--no-color` (ASH handles formatting) |
| Progress output | Always `--quiet` (ASH captures stderr and renders its own progress) |

### Managed by ASH Framework (not plugin-controlled)

| Feature | ASH Flag | Notes |
|---------|----------|-------|
| Suppressions | `global_settings.suppressions` in the ASH config file | ASH manages centrally |
| Output directory | `--output-dir` | Uses `.ash/ash_output/scanners/ferret-scan/` |
| Offline mode | `ASH_OFFLINE=true` | Respects environment variable |

### Plugin-Specific Options (CAN be configured)

<!-- doctest: options of=scanners.ferret-scan -->
| Option | Description | Default |
|--------|-------------|---------|
| `confidence_levels` | Filter by confidence: high, medium, low | `"all"` |
| `checks` | Specific checks to run | `"all"` |
| `recursive` | Scan directories recursively | `true` |
| `config_file` | Path to ferret config file; auto-discovered when unset | `null` |
| `profile` | Profile name from config file | None |
| `exclude_patterns` | Patterns to exclude from scanning | `[]` |
| `show_match` | Display matched text in findings | `false` |
| `enable_preprocessors` | Extract text from documents | `true` |
| `finding_limit` | Max findings emitted via `ferret-scan --limit` (`0` = unlimited; guards against ferret-scan's 200 default silently truncating) | `0` |
| `fail_on_incomplete` | Pass `ferret-scan --fail-on-incomplete`, so ferret-scan exits 3 on partial coverage (accepted as non-fatal; SARIF still returned) | `false` |
| `respect_gitignore` | Pass `ferret-scan --respect-gitignore` (off by default; .gitignore hides high-value secret files) | `false` |
| `disable_ip_types` | Comma-separated INTELLECTUAL_PROPERTY sub-types to skip via `ferret-scan --disable-ip-types` | `null` |
| `explain` | Pass `ferret-scan --explain` for an offline per-finding rationale/verdict/suppression-reason | `false` |
| `validator_budget` | Per-validator time budget via `ferret-scan --validator-budget` (e.g. `all=2m`) | `null` |
| `max_live_bytes` | Memory cap on extracted content via `ferret-scan --max-live-bytes` (e.g. `256MB`) | `null` |
| `ferret_debug` | Enable ferret-scan's own debug logging (preprocessing/validation flow) | `false` |
| `ferret_verbose` | Enable ferret-scan's own verbose output (detailed finding info) | `false` |
| `tool_version` | Version constraint for installation; unset uses `>=2.4.5,<2.7.0` | `null` |
| `skip_version_check` | Bypass version validation | `false` |

Note: Bare `debug` and `verbose` are blocked to avoid confusion with ASH's `--debug`/`--verbose` flags. Use the `ferret_` prefixed versions instead.

## Version Compatibility

### Updating Version Constants

When ferret-scan releases a new version:

1. **Test the new version** with the plugin
2. **Update constants** in `ferret_scanner.py`:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
# If new version is compatible:
MAX_SUPPORTED_VERSION = "3.0.0"  # Bump to next major
DEFAULT_VERSION_CONSTRAINT = ">=0.1.0,<3.0.0"

# If new version has breaking changes:
# Add version-specific handling in the code
```

3. **Update tests** in `test_ferret_scanner.py` if needed
4. **Update documentation** in README.md and ferret-scan-plugin.md

### Version Helper Functions

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
parse_version("1.2.3")  # Returns (1, 2, 3)
compare_versions("1.0.0", "2.0.0")  # Returns -1 (v1 < v2)
is_version_compatible("1.5.0", "1.0.0", "2.0.0")  # Returns True
```

## Unsupported Options

### Adding New Unsupported Options

If ferret-scan adds a new option that conflicts with ASH:

1. **Add to `UNSUPPORTED_FERRET_OPTIONS`** dictionary:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
UNSUPPORTED_FERRET_OPTIONS = {
    # ... existing options ...
    "new_option": "Explanation of why this option is not supported in ASH.",
}
```

2. **Add a test** in `TestFerretScanScannerUnsupportedOptions`:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
def test_unsupported_option_new_option_raises_error(self):
    """Test that using 'new_option' raises an error."""
    with pytest.raises(ValueError) as exc_info:
        FerretScannerConfigOptions(new_option=True)
    
    assert "Unsupported option 'new_option'" in str(exc_info.value)
```

3. **Update documentation** in README.md

### Categories of Unsupported Options

| Category | Options | Reason |
|----------|---------|--------|
| Output format | `format`, `output_format` | ASH requires SARIF |
| Web server | `web`, `port` | Not applicable for batch scanning |
| Redaction | `enable_redaction`, `redaction_*`, `memory_scrub` | Post-processing, not scanning |
| Suppressions | `generate_suppressions`, `show_suppressed`, `suppressions_file` | ASH manages centrally |
| Utility modes | `extract_text`, `preprocess_only`, `list_profiles` | Produce no SARIF scan results |
| Pre-commit | `pre_commit_mode` | ASH manages output/exit codes; use ASH's own pre-commit hook |
| Logging | `debug`, `verbose` | Use `ferret_debug`/`ferret_verbose` instead (avoids confusion with ASH flags) |

## Testing

### Running Tests

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Run all ferret plugin tests
uv run pytest tests/unit/plugin_modules/ash_ferret_plugins/ -v --no-cov -n 0

# Run specific test class
uv run pytest tests/unit/plugin_modules/ash_ferret_plugins/test_ferret_scanner.py::TestFerretScannerConfig -v

# Run with coverage
uv run pytest tests/unit/plugin_modules/ash_ferret_plugins/ -v --cov=automated_security_helper.plugin_modules.ash_ferret_plugins
```

### Test Structure

The tests are organized into classes by functionality:

| Test Class | Purpose |
|------------|---------|
| `TestFerretScannerConfig` | Configuration initialization |
| `TestFerretScanScannerUnsupportedOptions` | Unsupported option validation |
| `TestFerretScannerConfigProcessing` | Config to CLI argument translation |
| `TestFerretScanScannerASHConventions` | ASH convention compliance |
| `TestFerretScannerConfigFileDiscovery` | Config file auto-discovery |
| `TestFerretScanScannerDependencies` | Dependency validation |
| `TestFerretScanScannerArgumentResolution` | CLI argument building |
| `TestFerretScanScannerScanning` | Scan workflow |
| `TestFerretScanScannerTargetValidation` | Target directory validation |
| `TestFerretScanScannerErrorHandling` | Error handling |
| `TestFerretScanScannerVersionSupport` | Version compatibility |

### Key Test Fixtures (in `conftest.py`)

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
@pytest.fixture
def mock_plugin_context(tmp_path):
    """Creates a mock PluginContext with temp directories."""


@pytest.fixture
def default_ferret_config():
    """Returns default FerretScannerConfig."""


@pytest.fixture
def custom_ferret_config():
    """Returns FerretScannerConfig with custom options."""


@pytest.fixture
def mock_sarif_response():
    """Returns a valid SARIF response dict."""


@pytest.fixture
def mock_ferret_config_file(mock_plugin_context):
    """Creates a ferret.yaml file in the source directory."""
```

## Documentation

### Files to Update

When making changes to the plugin:

| Change Type | Files to Update |
|-------------|-----------------|
| New option | `ferret_scanner.py`, `README.md`, `ferret-scan-plugin.md`, `test_ferret_scanner.py` |
| New unsupported option | `ferret_scanner.py`, `README.md`, `test_ferret_scanner.py` |
| Version update | `ferret_scanner.py`, `README.md`, `ferret-scan-plugin.md` |
| Bug fix | `ferret_scanner.py`, `test_ferret_scanner.py` |
| Architecture change | All files including `DEVELOPMENT.md` |

### Documentation Locations

- **User docs**: `automated_security_helper/plugin_modules/ash_ferret_plugins/README.md`
- **Full docs**: `docs/content/docs/plugins/alpha/ferret-scan-plugin.md`
- **Alpha index**: `docs/content/docs/plugins/alpha/index.md`
- **Developer docs**: `automated_security_helper/plugin_modules/ash_ferret_plugins/DEVELOPMENT.md` (this file)

## Common Maintenance Tasks

### Task 1: Update for New ferret-scan Version

1. Install the new version: `pip install ferret-scan==X.Y.Z`
2. Run the test suite: `uv run pytest tests/unit/plugin_modules/ash_ferret_plugins/ -v`
3. If tests pass, update version constants if needed
4. If tests fail, add version-specific handling or update tests

### Task 2: Add a New Supported Option

1. Add field to `FerretScannerConfigOptions` class:
   <!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
   ```python
   new_option: Annotated[
       bool,
       Field(description="Description of the option"),
   ] = False
   ```

2. Add processing in `_process_config_options()`:
   <!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
   ```python
   if options.new_option:
       self.args.extra_args.append(ToolExtraArg(key="--new-option", value=None))
   ```

3. Add tests in `test_ferret_scanner.py`
4. Update documentation

### Task 3: Handle Breaking Change in ferret-scan

1. Identify the breaking change
2. Add version-specific handling:
   <!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
   ```python
   if compare_versions(self.tool_version, "2.0.0") >= 0:
       pass  # New behavior for v2.0.0+
   else:
       pass  # Old behavior
   ```
3. Update version constants
4. Update tests and documentation

## Gotchas and Caveats

### 1. Subprocess Mocking in Tests

When testing the scan workflow, you must mock multiple methods:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
with (
    patch.object(scanner, "_pre_scan", return_value=True),
    patch.object(scanner, "_post_scan"),
    patch.object(scanner, "_run_subprocess") as mock_subprocess,
    patch.object(scanner, "_plugin_log"),
    patch("builtins.open", mock_open(read_data=json.dumps(mock_sarif_response))),
    patch("pathlib.Path.exists", return_value=True),
):
    ...  # run the scan under test here
```

**Why**: The scanner uses subprocess to run ferret-scan, and we don't want to actually execute it in unit tests.

### 2. Version Check During Dependency Validation

The version check runs during `validate_plugin_dependencies()`, not during scanning. This means:

- Version warnings appear early in the scan process
- Incompatible versions don't block execution (just warn)
- The `skip_version_check` option must be set before validation

### 3. Config File Discovery Order

The config file discovery has a specific priority order. If a user specifies `config_file` but it doesn't exist, the plugin will NOT fall back to auto-discovery - it will return `None` and log a warning.

### 4. Debug/Verbose: ferret_ Prefix Required

Bare `debug` and `verbose` are blocked to avoid confusion with ASH's `--debug`/`--verbose`.
Use `ferret_debug: true` and `ferret_verbose: true` to control ferret-scan's own output.

ASH's logger level is always TRACE (5) — actual filtering happens at the RichHandler level,
so ASH's flags don't propagate to plugins. The `ferret_` prefix makes the intent explicit.
See `docs/_investigation/log-level-file-handler-disclosure.md` for full details.

### 5. SARIF Output File Location

The SARIF output file is written to:
```text
{results_dir}/{target_type}/ferret-scan.sarif
```

For example: `.ash/ash_output/scanners/ferret-scan/source/ferret-scan.sarif`

### 6. Edge Case: Empty and Missing Target Directories

**Empty directory**: The plugin skips the invocation entirely (the `scan()` empty/missing
guard returns `True` before ferret-scan is called). If ferret-scan *is* invoked on a tree
with no findings, current versions (v2.3.1+) emit `results: []` (an empty array, not the
older `null`); `SarifReport.model_validate` accepts both. ASH completes with 0 actionable
findings. No crash, no error — graceful skip.

**Missing directory**: ASH itself throws `FileNotFoundError` before any plugin is invoked (the framework calls `os.chdir(source_dir)` in `run_ash_scan.py`). This is an ASH-level issue, not a plugin concern. The plugin's own `scan()` method also guards against this by returning `True` (skip) for non-existent paths, but that code path is never reached when running through `ash scan`.

### 7. Pydantic Model Validator Timing

The `validate_no_unsupported_options` validator runs in `mode="before"`, meaning it validates the raw input dict before Pydantic processes it. This catches unsupported options even if they're not defined as fields.

### 8. Extra Args Accumulation

The `_process_config_options()` method appends to `self.args.extra_args`. To prevent accumulation when called multiple times, the method clears `self.args.extra_args = []` at the start of each invocation. This was added to handle the case where `_resolve_arguments` calls `_process_config_options`, and the base class `model_post_init` also calls it.

### 9. Exclude Patterns: Semantics Differ Between 2.4.x and 2.5.x

**2.5.x** (ferret-scan #682 in 2.5.0, #736 in 2.5.2): matching is glob-only, against the
whole path, the base name, and each path segment, and a relative pattern containing
`/` is resolved against the scan root. There is no substring branch. Measured with
ASH's own ignore list on a tree built for it: 2.4.5 skipped `.github/` because the
`.git` pattern matched it as a substring, and did not apply `test-results/**` or
`tests/pytest-temp/**`; 2.5.2 scans `.github/` and applies both. ferret-scan 2.5.x also
prints one stderr note listing patterns that matched nothing, which is informational.

The rest of this section describes 2.4.x, the minimum supported line.

Correction (verified against ferret-scan v2.4.5, `isExcluded` in `cmd/main.go`): the
earlier claim that `ferret-scan --exclude` uses "simple names, not globs" is wrong. Each pattern is
tested several ways — Go `filepath.Match` glob against the full path **and** the
basename (`*`, `?`, `[abc]` supported; `**` globstar is **not**), a plain
`strings.Contains` substring match against the full path, and a `dir/`-segment match.
So `*.pyc` works as a glob, and a bare `.venv` excludes any path containing "`.venv`".
The practical guidance is unchanged — use `.venv`, not `.venv/**` (globstar is
unsupported) — but note the substring branch means a short token like `test` or `build`
can over-exclude any path containing it. The plugin joins all patterns into a single
comma-separated `ferret-scan --exclude` value (e.g., `--exclude .venv,.git,*.pyc`).

The substring branch is why the plugin's exclusion of a link that leaves the scanned
tree (`_link_exclude_patterns`) refuses the target when another walked file's path
contains the link's pattern: on 2.4.x, the pattern for a link `conf.py` would also
leave out `conf.py.bak` and everything below `conf.py.d/`.

It is also why the global ignore paths are not passed as written. A bare `.` or
`api` would leave out every path holding it. `_ignore_exclude_patterns` passes the
paths ASH itself ignores (`ignored_entries`, which matches each ignore path as ASH
does when it drops findings): a file as its escaped full path, and a fully ignored
directory as its escaped full path followed by `/*`, the output-directory form. A
pattern another walked file that nothing ignores holds is left out rather than
widened, and so is a path with a comma; ferret-scan reads those files and ASH drops
their findings. The configured `exclude_patterns` are passed as written.

The substring branch is why the plugin's exclusion of a link that leaves the scanned
tree (`_link_exclude_patterns`) refuses the target when another walked file's path
contains the link's pattern: on 2.4.x, the pattern for a link `conf.py` would also
leave out `conf.py.bak` and everything below `conf.py.d/`.

It is also why the global ignore paths are not passed as written. A bare `.` or
`api` would leave out every path holding it. `_ignore_exclude_patterns` passes the
paths ASH itself ignores (`ignored_entries`, which matches each ignore path as ASH
does when it drops findings): a file as its escaped full path, and a fully ignored
directory as its escaped full path followed by `/*`, the output-directory form. A
pattern another walked file that nothing ignores holds is left out rather than
widened, and so is a path with a comma; ferret-scan reads those files and ASH drops
their findings. The configured `exclude_patterns` are passed as written.

### 10. CLI Args Override the Bundled Config's Defaults (`ferret-scan --exclude`, `ferret-scan --recursive`)

Correction (verified against ferret-scan v2.4.5): an earlier version of this note claimed
the bundled `ferret-config.yaml`, when loaded via `--config`, overrides CLI arguments so
ASH's `ferret-scan --exclude` "may be silently ignored" unless `use_default_config: false`. **That is
backwards.** ferret-scan's CLI flags take precedence over the config file's `defaults`:

```text
# bundled --config + --exclude skipdir   → skipdir IS excluded (CLI --exclude wins)
# bundled --config + --recursive          → nested files ARE found, even though the
#                                            bundled config's defaults set recursive:false
```

So ASH's `exclude_patterns` (and the paths the global ignore paths ignore, which the
plugin adds to `ferret-scan --exclude`; section 9) are **honored regardless of `use_default_config`**, a security-relevant
guarantee: ignore paths are respected. Setting `use_default_config: false` is **not**
required for excludes to work.

What `use_default_config` actually controls is whether the bundled config's *validator and
profile configuration* (IP `internal_urls`, social-media patterns, the named profiles) is
loaded at all. Choose `false` when you want only ferret-scan's built-in defaults plus your
explicit ASH options (as `.ash_alpha_plugins.yaml` does); choose `true` (the default)
to pick up the bundled validator patterns. Either way, CLI `ferret-scan --exclude`/`ferret-scan --recursive` win.

Caveat: this reasoning applies to the *bundled* config, whose `defaults` block declares no
`exclude_patterns` of its own. A hand-written config file that itself sets excludes could
still contribute additional exclusions on top of the CLI value — CLI precedence means the
CLI value is applied, not that a config-defined exclude is discarded.

(The pre-push validation script's former `CONFIG-OVERRIDE-EXCLUDES` check enforced the old,
false premise and was removed on 2026-09-14 — see `scripts/validate_ferret_plugin.py` §9.)

### 11. `SECRET-SECRET-KEYWORD` Triggers on Variable Names, Not Values

The `SECRET-SECRET-KEYWORD` detection rule matches on variable/key **names** like
`API_KEY`, `SECRET`, `PASSWORD`, `TOKEN`, `PRIVATE_KEY`, etc. — regardless of the
assigned value. Even `API_KEY` followed by `= "placeholder"` will be flagged.
The detector matches the keyword name next to an assignment operator.

This applies to Python source, YAML config, markdown documentation, and any other
scanned file type. The fix is to rename the variable to something neutral (e.g.,
`SETTING`, `CONFIG_VALUE`, `TEST_PARAM`) in test fixtures and documentation examples.
If renaming isn't practical (e.g., documentation explaining the problem), add a
suppression with line number to both `.ash.yaml` and `.ash/.ash_alpha_plugins.yaml`.

## False Positive Suppression and CI

### Design decision: API_KEY_OR_SECRET stays ENABLED, false positives are suppressed

**Context.** ferret-scan v2.3.3 added unquoted keyword-assignment detection to the
`SECRETS` validator. An ordinary identifier whose *name* is a secret keyword
(`session`, `token`, `secret`, `password`, `api_key`, …) placed next to an assignment
is now reported as `API_KEY_OR_SECRET`, at HIGH confidence, regardless of the value.
Generated Pydantic/OCSF models (a login/session object field), MCP session locals,
Terraform locals whose name contains "secret", and test fixtures all trip it. This is
the detector that reddened PRs when CI floated to a newer binary.

**Why the obvious fix ("just disable the generic type in the bundled config") is NOT
viable.** ferret-scan provides **no configuration knob to disable a `SECRETS` sub-type**.
`validators.<name>.disabled_types` is honoured **only by the `intellectual_property`
validator** — every other validator, `secrets` included, silently ignores it. This is
stated in ferret-scan's own docs (`docs/configuration.md`: *"A `disabled_types` block
under a validator that does not read it — every validator except `intellectual_property`
— is correctly silent"*) and in the source (`internal/validators/secrets/validator.go`,
whose help says *"No additional configuration is required"*).

Per the ferret-scan maintainers this is **intentional, not a defect**: `disabled_types` was
scoped to the IP validator on purpose (see `docs/configuration.md` and
`COVERAGE_DISCLOSURE.md`, which states *"Only the intellectual-property validator honours
`disabled_types`; the key is inert elsewhere"*) and was never generalized. The *silent*
part — a `disabled_types` under `secrets` neither works nor warns — is a **known
limitation**: validator config sections are schema-opaque, so ferret-scan cannot today warn
about unrecognized keys inside them. Generalizing `disabled_types` to the `secrets`
validator is a reasonable **upstream feature request** (file against `awslabs/ferret-scan`);
until it lands, the config knob genuinely does not exist. It was also confirmed
empirically against v2.4.5:

```text
# a Pydantic-style file with a field named for a session object, typed and
# assigned (the exact line is omitted here on purpose — see the "do not quote"
# gotcha below; writing it verbatim would make THIS doc a finding)
$ ferret-scan --file sample.py --checks SECRETS --format sarif
  → 4 API_KEY_OR_SECRET findings (the session-field line scores 93 = HIGH)

# same scan, with a config that tries to "disable" the type under the
# secrets validator (disabled_types):
$ ferret-scan --file sample.py --checks SECRETS --config disable.yaml --format sarif
  → STILL 4 findings — the block is silently ignored
```

So there is no bundled-config (or any tool-level) setting that removes just this type.
Dropping `SECRETS` from `checks` entirely would work but throws out all *real* secret
detection (AWS keys, GitHub tokens, entropy hits), which is unacceptable.

**Alternatives considered.**

| Option | Verdict | Why |
|--------|---------|-----|
| **1. Disable the generic type in the bundled `ferret-config.yaml`** (`validators.secrets.disabled_types`) | ❌ Not viable | The knob does not exist for `secrets` — silently ignored (proof above). This was the originally-requested approach; it cannot be implemented. |
| **2. Plugin-level post-filter** — drop `API_KEY_OR_SECRET` results from the SARIF in the plugin, default-on | ❌ Rejected | Works, but silently discards a whole finding type for *every* consumer of the plugin, including real generic-secret hits an entropy/keyword match would otherwise catch. Too blunt, and hides signal in the plugin where users can't see the filtering. |
| **3. Keep the detector enabled; suppress/exclude the false positives** | ✅ Chosen | Real secrets are still detected. False positives are handled with ASH's existing, visible, per-path suppression + `exclude_patterns` mechanism — the same one already used for the CycloneDX schema and `pyproject.toml`. Each suppression carries a reason and shows up in `ash config validate` / the unused-suppressions report. |

**The policy (chosen 2026-09-13).** Keep `API_KEY_OR_SECRET` **enabled** and manage its
false positives with ASH's own controls:

1. **`exclude_patterns`** in the ferret scanner block for whole directories that only
   ever produce noise (build output, vendored trees).
2. **Path-scoped suppressions** (`rule_id: API_KEY_OR_SECRET`) in
   `.ash/.ash_alpha_plugins.yaml` for specific FP files/globs.

**How the suppression behaves.** ASH applies `global_settings.suppressions` during result
*aggregation*, after ferret-scan runs. ferret-scan still emits the finding into its own
scanner SARIF (`.ash/ash_output/scanners/ferret-scan/source/ferret-scan.sarif`), and ASH
then marks any finding whose `(path, rule_id)` matches a suppression as **suppressed** so
it does not count as actionable and does not fail the scan. A suppressed finding is
therefore *recorded, not hidden* — it stays visible in the report as suppressed, with its
reason, which is the property option 2 (a silent plugin filter) would have lost.

**Current false-positive inventory (ferret-scan v2.4.5, `SECRETS` at HIGH confidence).**
All six are the same shape — a `session`/`secret` keyword adjacent to an assignment,
matched on the *name*, never a real credential:

| File | Why it is a false positive |
|------|----------------------------|
| `automated_security_helper/schemas/ocsf/ocsf_vulnerability_finding.py` (2 fields) | Generated by datamodel-codegen; typed model fields for a login/session object. Any real fix belongs on the source JSON schema. |
| `automated_security_helper/cli/mcp/sessions.py` | A local variable named for an MCP session object; the value is a constructed object. |
| `deploy/terraform/modules/fargate/main.tf` | A local whose name contains "secret" (`manage-auth-secret`); its value is a boolean computed from whether an optional input was supplied. |
| `tests/unit/cli/mcp/test_sessions.py` (2 locals) | Test locals named for session objects. Suppressed by this exact path (not `tests/**`) so a real hardcoded credential added to another test later is not silently hidden. |

**Gotcha — do not quote the offending line in a suppression reason.** The suppression
`reason` text lives in `.ash/.ash_alpha_plugins.yaml`, a file ferret-scan also scans
(`.ash/` is not excluded). Writing the `keyword` + assignment shape verbatim makes the
reason itself a new `API_KEY_OR_SECRET` finding. Paraphrase instead (e.g. "a login/session
object field") — the existing entries do this deliberately.

**Verification (must stay true).** With the suppressions in place:
`ash scan --scanners ferret-scan --config .ash/.ash_alpha_plugins.yaml` reports
ferret-scan **PASSED with 0 actionable findings** (8 total: 2 PASSPORT + 6
API_KEY_OR_SECRET, all suppressed). If a future ferret-scan version changes which lines
trip the detector, re-run that scan, read the new hits, and add/adjust suppressions —
do not switch to disabling the check.

**If ferret-scan later adds a real disable knob** (e.g. a `secrets.disabled_types` that is
actually read), revisit this: prefer disabling the generic type at the tool level over
maintaining a suppression list. Until then, suppressions/excludes are the only working
mechanism.

### Suppression Strategy

ASH supports suppressions in the config file under `global_settings.suppressions`.
Ferret-scan suppressions must be added to **both** `.ash.yaml` and
`.ash/.ash_alpha_plugins.yaml` — the PR scan workflow uses `.ash.yaml`
while the alpha validation workflow uses `.ash_alpha_plugins.yaml`.
(Exception: ferret-scan is only *enabled* in `.ash_alpha_plugins.yaml`, so
ferret-specific rules like `API_KEY_OR_SECRET` only need to live there. This is
**load-bearing**: if anyone enables ferret-scan in `.ash.yaml`, the ferret
suppressions above must be copied there too, or PR scans will go red with no coverage.)

Suppressions with `line_start`/`line_end` fields are the preferred approach for
documentation examples that intentionally contain triggering patterns. For test
fixtures and source code, eliminating the trigger from source is preferred when
practical. Never pin a line for a finding in a document or binary (PDF, DOCX,
images): ferret-scan's line there indexes its extracted text, not the file's
bytes, so the pin breaks on a re-save; use the exact file path + `rule_id`
instead, optionally narrowed with the engine scope below.

### Engine-Scoped Suppressions (`scope.engines.ferret-scan`)

The plugin owns the `scope.engines.ferret-scan` block of an ASH suppression
(`utils/suppression_scope_registry.py`; registered at module import, mirroring
cdk-nag). `FerretScopeBlock` defines the keys:

- `confidence_level`: `low` | `medium` | `high` or a list; matched
  case-insensitively against the result's `confidenceLevel` property.
- `validator`: the detector name from the result's `validator` property; exact,
  case-insensitive, never a glob.

Design rules, enforced by `validate_suppression_scope` /
`suppression_scope_matches` and pinned by
`tests/unit/plugin_modules/ash_ferret_plugins/test_ferret_suppression_scope.py`:
an empty block, an empty value and an unknown band are refused at config time;
everything fails closed at match time (unknown key, unparseable `properties`,
missing property → no match); both keys must match when both are present.
`split_rule_qualifier` keeps the inherited no-split default — ferret-scan rule
ids carry no granular qualifier.

### Two-Pronged Approach

| Situation | Approach |
|-----------|----------|
| Test fixtures with secret-like variable names | Rename to neutral names (`SETTING`, `CONFIG_VALUE`, `TEST_PARAM`) |
| Documentation explaining the detection pattern | Add a suppression with `line_start`/`line_end` to both `.ash.yaml` and `.ash/.ash_alpha_plugins.yaml` |
| Hardcoded PII in test data generators | Use generator functions with `random.seed()` for reproducibility |
| Hex-like strings that trigger entropy detectors | Generate values at runtime, not as string literals in source |

### Adding a Suppression

Add entries under `global_settings.suppressions` in **both** `.ash.yaml` and
`.ash/.ash_alpha_plugins.yaml`:

```yaml
global_settings:
  suppressions:
    - path: docs/example.md
      rule_id: SECRET-SECRET-KEYWORD
      line_start: 42
      line_end: 42
      reason: Documentation example showing the SECRET-SECRET-KEYWORD detection pattern.
```

The path and line numbers are an illustration. Use the path of your file and the line
its content is on now; give both `line_start` and `line_end`, because a `line_start`
with no `line_end` covers every later line to the end of the file.

Fields:
- `path`: Relative path to the file (supports fnmatch patterns)
- `rule_id`: The rule ID to suppress (e.g., `SECRET-SECRET-KEYWORD`)
- `line_start` / `line_end`: Line range for precision (strongly recommended)
- `reason`: Why this suppression exists
- `expiration`: Optional expiry date (e.g., `"2026-06-01"`)

When you add or move a suppression, update the `line_start`/`line_end` values if
the target content shifts. The validation script (check #10) verifies that every
SECRET-SECRET-KEYWORD hit its pattern finds in ferret plugin files is covered by an
entry that has `line_start`. It does not check that a pinned range still points at
its line; see "Keeping Suppressions in Sync" below.

### Test Data Generator (`scripts/generate_test_docx.py`)

The synthetic test data docx is generated by `scripts/generate_test_docx.py`. All
PII-like data (credit cards, SSNs, passports, phone numbers, names) is produced by
generator functions seeded with `random.seed(42)` for reproducibility. No hardcoded
sensitive-looking strings appear in the Python source.

To regenerate the test data:
<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
uv run python scripts/generate_test_docx.py
```

The generated file (`tests/test_data/scanners/ferret-scan/synthetic-pii-test.docx`)
is in `tests/test_data/`, which is excluded from scanning via ASH's `ignore_paths`
and the ferret-scan `exclude_patterns` config.

### Keeping Suppressions in Sync

When editing files that have line-specific suppressions, verify the line numbers
are still correct in **both** config files. The validation script's check #10
(`SUPPRESSION-COVERAGE`) does not look at where a range points: it fails a keyword
hit that only entries without `line_start` cover. For the line-pinned
`SECRET-SECRET-KEYWORD` entries in `.ash_alpha_plugins.yaml`,
`tests/unit/test_ci_ferret_self_scan_pins.py` fails when the line an entry was
written for is outside its range, and names the line to use. A new line-pinned
entry needs a row in that test, holding a fragment of its line. The test reads only
`.ash_alpha_plugins.yaml`; a pinned entry in `.ash.yaml` is not checked.
`SECRET-SECRET-KEYWORD` is a detect-secrets rule id, and detect-secrets is off in the
alpha config, so the test keeps these entries accurate in case it is turned on.

### Pre-Push Validation Script (`scripts/validate_ferret_plugin.py`)

Run this before pushing to catch known CI failure patterns locally:

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
uv run python scripts/validate_ferret_plugin.py
```

The script checks for:

| Check | What it catches |
|-------|-----------------|
| `SECRET-SECRET-KEYWORD` | Variable names like `API_KEY`, `PASSWORD`, `TOKEN` that trigger secret detection regardless of value |
| `HARDCODED-PII` | Credit card numbers or SSNs as string literals in source |
| `HEX-HIGH-ENTROPY-STRING` | Long hex strings (32+ chars) that trigger entropy detectors |
| `EXCLUDE-GLOB-SYNTAX` | Exclude patterns using `**/` globstar syntax (ferret-scan's `filepath.Match` supports `*`/`?`/`[..]` but not `**`) |
| `TEST-COUNT` | Ensures the unit test count hasn't regressed below 67 |
| `WINDOWS-PATH` | `str(Path)` instead of `Path.as_posix()` in CLI argument building — backslashes break ferret-scan on Windows |
| `EXCLUDE-MULTIPLE-ARGS` | Looping over exclude patterns to append individual `ferret-scan --exclude` args instead of joining into one comma-separated value |
| `FERRET-IN-ASH-YAML` | ferret-scan registered in `.ash.yaml` instead of `.ash_alpha_plugins.yaml` (it's an alpha plugin) |
| `CONFIG-OVERRIDE-EXCLUDES` | *(removed 2026-09-14 — false premise; ferret-scan CLI args override the bundled config's defaults, so excludes are honoured regardless of `use_default_config`. See gotcha §10.)* |
| `SUPPRESSION-COVERAGE` | A SECRET-SECRET-KEYWORD hit in ferret plugin files covered only by `.ash_alpha_plugins.yaml` entries without `line_start` (it does not check where a pinned range points) |

These checks mirror what CI's `--ignore-suppressions` scan will flag. Passing this
script locally means no surprises on the PR.

The script also runs automatically as a unit test (`TestFerretPluginValidation::test_validate_ferret_plugin_passes`),
so any regression will fail the test suite in CI.

#### Adding a New Check

When you discover a new CI failure pattern, add a check to the script:

1. Add a new numbered section in `scripts/validate_ferret_plugin.py` following the existing pattern
2. Define a regex or file-scanning function
3. Decorate it with `@check("CHECK-NAME: description")`
4. Use `fail(check_name, filepath, line_num, message)` to report issues
5. Update `EXPECTED_MIN_TESTS` if you added new unit tests
6. Update this table in DEVELOPMENT.md

Example skeleton:

<!-- doctest: illustrative reason="a fragment of plugin code that names objects defined elsewhere" -->
```python
# ----------------------------------------------------------------------------
# 10. Your new check description
# ----------------------------------------------------------------------------


@check("NEW-CHECK: brief description of what it catches")
def check_new_thing():
    for filepath in ALL_FILES:
        if filepath.suffix not in (".py", ".md", ".yaml", ".yml"):
            continue
        lines = filepath.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines, 1):
            if some_bad_pattern.search(line):
                fail(
                    "NEW-CHECK",
                    filepath.relative_to(PROJECT_ROOT),
                    i,
                    f"Description of what's wrong: {line.strip()[:80]}",
                )
```

Run `uv run python scripts/validate_ferret_plugin.py` to verify your new check works,
then run `uv run pytest tests/unit/plugin_modules/ash_ferret_plugins/ -v --no-cov -n 0`
to confirm the test suite still passes.

## Bundled Config File (`ferret-config.yaml`) Safety

The plugin ships a `ferret-config.yaml` that is passed to the ferret-scan binary
via `--config`. This file is consumed by ferret-scan itself — it is **not** parsed
by the ASH Pydantic model. The two config layers are completely independent:

| Layer | File / Source | Validated by | Contains |
|-------|--------------|-------------|----------|
| ASH plugin options | `.ash.yaml` → `scanners.ferret-scan.options` | `FerretScannerConfigOptions` (Pydantic) | Plugin behaviour: confidence, checks, recursive, profile, etc. |
| ferret-scan tool config | `ferret-config.yaml` (passed via `--config`) | ferret-scan binary | Tool behaviour: validators, patterns, profiles, defaults, redaction, suppressions |

### Why "unsupported" options in the config file are safe

The config file contains options that are listed as unsupported in the ASH plugin
(`format`, `debug`, `verbose`, `show_suppressed`, `generate_suppressions`, etc.).
These are safe because:

1. **CLI flags override config file values.** The plugin always passes `--format sarif`
   and `--no-color` on the command line. ferret-scan's CLI flags take precedence over
   config file defaults and profile values.

2. **The Pydantic validator only fires on ASH plugin options.** The
   `validate_no_unsupported_options` model validator runs on the dict passed to
   `FerretScannerConfigOptions` (i.e., what's under `scanners.ferret-scan.options`
   in `.ash.yaml`). It never sees the contents of `ferret-config.yaml`.

3. **Verified across all profiles.** Every profile in the bundled config (including
   those with `format: text`, `format: yaml`, `format: junit`, `debug: true`,
   `show_suppressed: true`) produces valid SARIF output when the plugin's
   `--format sarif` CLI flag is applied.

### Updating the bundled config from upstream

It is safe to copy the default config directly from the
[ferret-scan public repo](https://github.com/awslabs/ferret-scan/blob/main/examples/ferret.yaml),
provided that:

1. **New ferret-scan CLI options** that conflict with ASH conventions are added to
   `UNSUPPORTED_FERRET_OPTIONS` in `ferret_scanner.py` (so users can't set them
   via ASH plugin config).

2. **New config-file-only options** (validators, patterns, preprocessors, etc.)
   require no plugin changes — ferret-scan handles them transparently.

3. **Active `internal_urls` patterns** are reviewed for appropriateness. The upstream
   example may include cloud-provider-specific patterns (AWS S3, corporate network,
   etc.) that should be commented out or customized for the target audience. The
   bundled config keeps AWS S3 and generic corporate patterns active; all others
   are commented out with instructions.

4. **Profiles with `format:` values** other than `sarif` are fine — the CLI
   `--format sarif` always wins. No need to strip them.

## Manual Testing Guide

Before releasing changes to the ferret-scan plugin, perform these manual tests to verify end-to-end functionality.

### Test Data Location

The project includes comprehensive test data for ferret-scan at:
```text
tests/test_data/scanners/ferret-scan/
├── sample.txt                # Text file with various sensitive data patterns
└── synthetic-pii-test.docx   # Synthetic document for preprocessor testing (generated, Apache-2.0)
```

The `sample.txt` file contains examples across confidence levels:
- **High confidence**: Valid credit cards (Visa, MasterCard, AMEX, Discover, JCB), valid passports (US, UK, Canadian, EU, MRZ)
- **Medium confidence**: Test cards, suspicious passport patterns
- **Low confidence**: Invalid checksums, repeated digits, wrong lengths
- **False positives**: SKUs, serial numbers, phone numbers, dates, code snippets
- **Edge cases**: Mathematical constants, formatting variations, mixed contexts
- **International examples**: European, Asian, North American formats

### Prerequisites

<!-- doctest: illustrative reason="installs a tool over the network" -->
```bash
# Ensure ferret-scan is installed
pip install ferret-scan
ferret-scan --version
```

Ensure the plugin is enabled in `.ash.yaml`:
```yaml
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_ferret_plugins
```

### Test Scenarios

#### 1. Basic Plugin Discovery

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Verify plugin is discovered by ASH
uv run ash plugin list | grep -i ferret
# Expected: ferret-scan should appear in the list
```

#### 2. Basic Scan with Test Data

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Run a basic scan using the project's test data
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan

# Check output
ls -la .ash/ash_output/scanners/ferret-scan/source/
# Expected: ferret-scan.sarif file should exist with findings
```

#### 3. SARIF Output Verification

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Verify SARIF format
cat .ash/ash_output/scanners/ferret-scan/source/ferret-scan.sarif | jq '.version'
# Expected: "2.1.0"

# Check for findings (should find credit cards, passports, SSNs, etc.)
cat .ash/ash_output/scanners/ferret-scan/source/ferret-scan.sarif | jq '.runs[0].results | length'
# Expected: > 0 (should find many sensitive data patterns)

# View finding types
cat .ash/ash_output/scanners/ferret-scan/source/ferret-scan.sarif | jq '[.runs[0].results[].ruleId] | unique'
# Expected: Various rule IDs for credit cards, passports, etc.
```

#### 4. Ferret-Scan Debug Mode (ferret_debug)

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Enable ferret-scan's own debug output (independent of ASH logging)
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan \
    --ash-plugin-modules automated_security_helper.plugin_modules.ash_ferret_plugins \
    --config-overrides 'scanners.ferret-scan.options.ferret_debug=true' 2>&1
# Expected: ferret-scan debug output showing preprocessing and validation flow
```

#### 5. Ferret-Scan Verbose Mode (ferret_verbose)

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Enable ferret-scan's own verbose output (independent of ASH logging)
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan \
    --ash-plugin-modules automated_security_helper.plugin_modules.ash_ferret_plugins \
    --config-overrides 'scanners.ferret-scan.options.ferret_verbose=true' 2>&1
# Expected: ferret-scan verbose output with detailed finding info
```

#### 6. Custom Configuration Options

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Test with high confidence only
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan \
    --config-overrides "scanners.ferret-scan.options.confidence_levels=high"
# Expected: Should only show high-confidence findings (fewer results)

# Test with specific checks
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan \
    --config-overrides "scanners.ferret-scan.options.checks=CREDIT_CARD"
# Expected: Should only show credit card findings
```

#### 7. Version Compatibility Warning

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# If you have an incompatible version installed, verify warning is shown
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan 2>&1 | grep -i "version"
```

#### 8. Unsupported Option Error

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Test that bare 'debug' is blocked (must use ferret_debug)
cat > /tmp/test-ash-config.yaml << 'EOF'
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_ferret_plugins
scanners:
  ferret-scan:
    enabled: true
    options:
      debug: true  # This should fail — use ferret_debug instead
EOF

uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --config /tmp/test-ash-config.yaml 2>&1
echo "exit=$?"
# Expected: exit=3, before any scanner runs, with
#   scanners.ferret-scan.options (scanner 'ferret-scan'): Value error, Unsupported
#   option 'debug' in ferret-scan plugin configuration. Use 'ferret_debug: true'
#   instead. ...
rm /tmp/test-ash-config.yaml
```

#### 9. Empty Directory Handling

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
mkdir -p /tmp/empty-test-dir
uv run ash scan --source-dir /tmp/empty-test-dir --ash-plugin-modules automated_security_helper.plugin_modules.ash_ferret_plugins 2>&1
# Expected: ferret-scan completes with 0 findings, SARIF has results: [] (empty array), no crash
rmdir /tmp/empty-test-dir
```

#### 9a. Missing Directory Handling

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
uv run ash scan --source-dir /tmp/this-does-not-exist --ash-plugin-modules automated_security_helper.plugin_modules.ash_ferret_plugins 2>&1
# Expected: ASH refuses before any plugin runs: "Source directory does not exist",
# exit 5 (a usage error). This is an ASH-level check, not a plugin concern
```

#### 10. Missing Binary Handling

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Temporarily rename ferret-scan binary
FERRET_PATH=$(which ferret-scan)
# Rename it, then run:
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan 2>&1
# Expected: Clear error about missing ferret-scan binary
# Remember to restore the binary!
```

#### 11. Profile Usage

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Test using a profile from the default config
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan \
    --config-overrides "scanners.ferret-scan.options.profile=quick"
# Expected: Should use the 'quick' profile settings (high confidence only)
```

#### 12. ASH Report Integration

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Verify ferret-scan results are included in aggregated ASH report
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan
cat .ash/ash_output/reports/ash.sarif | jq '.runs[] | select(.tool.driver.name == "ferret-scan")'
# Expected: ferret-scan run should be present in aggregated report
```

#### 13. Combined with Other Scanners

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Run ferret-scan alongside other scanners
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan,bandit
# Expected: Both scanners should run and results should be aggregated
```

#### 14. Document Preprocessing (DOCX)

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Test text extraction from Office documents
uv run ash scan --source-dir tests/test_data/scanners/ferret-scan --scanners ferret-scan \
    --config-overrides "scanners.ferret-scan.options.enable_preprocessors=true"
# Expected: Should scan both sample.txt and extract text from synthetic-pii-test.docx
```

### Quick Smoke Test Script

<!-- doctest: illustrative reason="a shell outline that needs ferret-scan and a checkout of this repository" -->
```bash
#!/bin/bash
# Save as test-ferret-plugin.sh
# Assumes plugin is enabled in .ash.yaml

set -e

echo "=== Ferret Plugin Smoke Test ==="

# Use project test data
TEST_DIR="tests/test_data/scanners/ferret-scan"
OUTPUT_DIR=".ash/ash_output"

echo "Test data directory: $TEST_DIR"

# Clean previous output
rm -rf "$OUTPUT_DIR"

# Run scan
echo "Running ASH scan..."
uv run ash scan --source-dir "$TEST_DIR" --scanners ferret-scan

# Verify output
if [ -f "$OUTPUT_DIR/scanners/ferret-scan/source/ferret-scan.sarif" ]; then
    echo "✓ SARIF output file created"
    
    FINDINGS=$(cat "$OUTPUT_DIR/scanners/ferret-scan/source/ferret-scan.sarif" | jq '.runs[0].results | length')
    echo "✓ Found $FINDINGS findings"
    
    if [ "$FINDINGS" -gt 0 ]; then
        echo "✓ Smoke test PASSED"
        
        # Show summary of finding types
        echo ""
        echo "Finding types detected:"
        cat "$OUTPUT_DIR/scanners/ferret-scan/source/ferret-scan.sarif" | jq -r '[.runs[0].results[].ruleId] | group_by(.) | map({rule: .[0], count: length}) | .[] | "  \(.rule): \(.count)"'
    else
        echo "✗ No findings detected (expected many)"
        exit 1
    fi
else
    echo "✗ SARIF output file not found"
    exit 1
fi

echo ""
echo "=== Test Complete ==="
```

### Cleanup

<!-- doctest: illustrative reason="runs in a checkout of this repository with ferret-scan installed" -->
```bash
# Remove ASH output (test data is part of the project, don't delete it)
rm -rf .ash/ash_output
```

## Scanner Return Contract

The `scan()` return type convention is not formally documented in ASH but is
consistent across all built-in and alpha scanners (surveyed: bandit, cdk-nag,
cfn-nag, checkov, detect-secrets, grype, npm-audit, opengrep, semgrep, syft,
snyk-code, trivy-repo). This plugin follows the same contract.

| Return Value | Meaning | `scan_phase.py` Handling |
|---|---|---|
| `SarifReport` | Happy path — validated SARIF results that hold at least one run | Full processing: path sanitization, suppressions, metrics extraction |
| `True` | Nothing to scan (empty dir, no scannable files) | Falls through all `isinstance` checks; container keeps defaults (no error, no findings) |
| `False` | `_pre_scan()` failed or dependencies not satisfied | Falsy → logs a WARNING, "Scanner {name} found its dependencies unavailable on the {target_type} files, marking as MISSING: {reason}", and sets `ScannerStatus.MISSING` on that target, with `missing_dependency_reason()` as its `missing_reason` |
| `None` | A link that leads nowhere is all the results path holds | Sets `status = "failed"` with error "Scanner returned None" |
| raw `dict` | JSON parsed but SARIF validation failed — fallback | Checks for `"status": "failed"`, then tries `severity_counts` or `findings` extraction |
| `raise ScannerError` | Fatal/unrecoverable failure, a run that ended without writing its results file (`results_not_written`) and a results file that is empty, holds no SARIF run or is not SARIF ASH can read included | Caught by exception handler → structured error dict with stack trace |

### Standard flow

```text
1. Empty/missing target?     → return True
2. _pre_scan() failed?       → return False
3. Dependencies not met?     → return False
4. Run subprocess
5. _post_scan()
6. Results file missing?     → raise ScannerError (results_not_written);
                               a link that leads nowhere → return None (bare return)
7. Read the file + ingest_sarif()
   ├─ Success               → return SarifReport
   ├─ JSONDecodeError       → raise ScannerError (results_unreadable)
   ├─ Empty file            → raise ScannerError (results_empty)
   ├─ Not SARIF ASH can read → raise ScannerError (results_unreadable)
   └─ No SARIF run          → raise ScannerError (results_no_run)
8. Outer exception           → raise ScannerError
```

### Key distinctions

- **`None` vs `False`**: `False` → `ScannerStatus.MISSING` (scanner couldn't run).
  `None` → `status = "failed"` (scanner ran but produced no usable output).
  These are different statuses in the framework.

- **`True` is a silent no-op**: `True` is not `None`, not falsy, not a `SarifReport`,
  and not a `dict`. It falls through every `isinstance` check and the container keeps
  its default state. Every scanner uses this for "nothing to scan" and the framework
  tolerates it.

- **Raw dict fallback is intentional**: When `json.load()` succeeds but
  `SarifReport.model_validate()` fails, returning the raw dict preserves data for
  downstream processing. `scan_phase.py` will attempt to extract `severity_counts`
  or iterate `findings` from it.

### What NOT to return

Ad-hoc dicts like `{"findings": [], "errors": [...]}` without `"status": "failed"`
will be treated as a successful scan with zero findings by `scan_phase.py`. Use
`return` (None) instead — the framework correctly marks the container as failed.

### Exit codes and `ferret-scan --fail-on-incomplete`

ferret-scan exits `0` on a normal scan (even when it finds sensitive data) and `3`
when `ferret-scan --fail-on-incomplete` is set (`fail_on_incomplete: true`) and a file could not be
fully scanned — coverage cut short by a timeout/budget, or the file could not be opened.

- `_run_subprocess` runs with `check=False`, so a non-zero exit never raises; `scan()`
  reads the SARIF file regardless of exit code.
- The scanner overrides `success_exit_codes = {0, 3}` so exit 3 is an **accepted,
  non-fatal** outcome — the (partial) SARIF is still returned. The invocation records
  `executionSuccessful=False` and `exitCode=3`, and the plugin logs a WARNING naming the
  incomplete coverage. Exit 3 is *not* a scanner failure; it is a deliberate integrity
  signal that findings may be missing. Exit `1` is deliberately **excluded** (unlike the
  base default `{0, 1}`): ferret-scan uses `os.Exit(1)` for genuine errors, so it must
  surface as a failure rather than be treated as success.

## ASH Integration Registration

When adding this plugin to an ASH installation (or contributing it upstream), three
files outside the plugin directory must be updated. The Trivy alpha plugin follows
this same pattern. The Snyk plugin is not in `.ash/.ash_alpha_plugins.yaml`: that
file is inside the scanned tree, and such a file cannot load a plugin package that
sends the scanned source off the host, so CI passes it with `--ash-plugin-modules`.

### 1. Register in `.ash/.ash_alpha_plugins.yaml`

Add the plugin module to `ash_plugin_modules`:

```yaml
ash_plugin_modules:
  - automated_security_helper.plugin_modules.ash_trivy_plugins
  - automated_security_helper.plugin_modules.ash_ferret_plugins   # <-- add
```

Add a scanner config block under `scanners:`:

```yaml
scanners:
  ferret-scan:
    enabled: true
    options:
      confidence_levels: "high"
      checks: "CREDIT_CARD,SECRETS,SSN,PASSPORT"
      recursive: true
      use_default_config: false
      exclude_patterns:
        - ".venv"
        - "tests/test_data"
        - ".ash/ash_output"
        - ".git"
        - "__pycache__"
        - "*.pyc"
```

> **Why `use_default_config: false`**: The bundled `ferret-config.yaml` is a
> comprehensive reference config. Setting `false` means the scan uses only ferret-scan's
> built-in defaults plus the explicit ASH options above, rather than loading the bundled
> validator/profile patterns. (It is **not** needed for excludes: CLI `ferret-scan --exclude` and
> `ferret-scan --recursive` win over the config's defaults regardless; see gotcha 10.)
>
> `.ash/.ash_alpha_plugins.yaml` is inside the scanned tree, and from such a file
> `use_default_config` and `profile` are ignored with a warning, because they choose
> which part of ferret-scan's config is used (`config/tool_config_trust.py`). The CI
> scans therefore also pass
> `--config-overrides scanners.ferret-scan.options.use_default_config=false`, and the
> line in the file only records the intent.

> **Why simple directory names in `exclude_patterns`**: Ferret-scan's `ferret-scan --exclude`
> matches with `filepath.Match` glob plus a substring fallback; the `**` globstar is
> not supported, so use `.venv` rather than `.venv/**`. Patterns are joined into a
> single comma-separated `ferret-scan --exclude` value.

### 2. Update CI workflow (`.github/workflows/ash-repo-scan-validation.yml`)

Add a `pip install ferret-scan` step in the "Install Alpha Plugin Tools" block,
alongside the Snyk and Trivy installs:

<!-- doctest: illustrative reason="installs ferret-scan from the network, as one step of a workflow in this repository" -->
```bash
# Install ferret-scan (cross-platform via pip)
echo "Installing ferret-scan..."
pip install ferret-scan

# Verify ferret-scan installation
ferret-scan --version
echo "ferret-scan installation completed!"
```

### 3. Update alpha plugin index (`docs/content/docs/plugins/alpha/index.md`)

Add ferret-scan to the "Available Alpha Plugins" list:

```markdown
- **[Ferret Scan Plugin](ferret-scan-plugin.md)** - Integrates Ferret Scan for
  comprehensive sensitive data detection (credit cards, passports, SSNs, API keys,
  secrets, and more)
```

## Related Resources

- [ferret-scan GitHub Repository](https://github.com/awslabs/ferret-scan)
- [ASH Plugin Development Guide](../../../docs/content/plugins/write-a-scanner.md)
- [ASH Scanner Plugin Architecture](../../../docs/content/plugins/write-a-scanner.md)
- [SARIF Specification](https://sarifweb.azurewebsites.net/)
