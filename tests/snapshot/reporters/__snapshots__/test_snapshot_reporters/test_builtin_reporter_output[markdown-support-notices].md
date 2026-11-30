# ASH security scan report

> [!CAUTION]
> **Scan incomplete**
>
> 6 actionable findings. Some inputs or scanners were not evaluated.
>
> **6 actionable** · 4 below threshold · 1 suppressed · 6/9 scanners completed
>
> Next action: Review findings, resolve coverage gaps, and scan again.

Project: ASH · Scan executed: 2026-01-15T12:00:00+00:00

## Summary

### Scanner results

| Scanner | Suppressed | Critical | High | Medium | Low | Info | Actionable | Result | Threshold |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| bandit | 0 | 0 | 1 | 0 | 1 | 0 | 1 | FAILED | MEDIUM (global) |
| cdk-nag | 0 | 0 | 0 | 0 | 0 | 0 | 0 | SKIPPED | MEDIUM (global) |
| cfn-nag | 0 | 0 | 0 | 0 | 0 | 0 | 0 | ERROR | MEDIUM (global) |
| checkov | 0 | 0 | 1 | 2 | 1 | 0 | 3 | FAILED | MEDIUM (global) |
| detect-secrets | 1 | 0 | 0 | 0 | 0 | 0 | 0 | PASSED | MEDIUM (global) |
| grype | 0 | 1 | 0 | 1 | 0 | 0 | 2 | FAILED | MEDIUM (global) |
| npm-audit | 0 | 0 | 0 | 0 | 0 | 0 | 0 | MISSING | MEDIUM (global) |
| semgrep | 0 | 0 | 0 | 0 | 1 | 1 | 0 | PASSED | MEDIUM (global) |
| syft | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASSED | MEDIUM (global) |

<details>
<summary>How to read scanner results</summary>

**Severity levels:** Critical, High, Medium, Low, Info. Suppressed findings are counted separately.

**Actionable** counts findings at or above each scanner's threshold.

**Result:** PASSED = no actionable findings; FAILED = threshold exceeded; MISSING = dependencies unavailable; SKIPPED = did not run (disabled, or nothing to scan); ERROR = execution error.

**Threshold** shows the minimum severity and its source: `global`, `config`, or `scanner`.

**Statistics calculation:** final aggregated SARIF, with suppressed findings excluded from actionable counts.

</details>

Scanners that did not run:

- cdk-nag (SKIPPED): left out of this run
- npm-audit (MISSING): its dependencies were not available; no reason was recorded, and ash.log has the scanner's own message

### Configuration support

This scan ran on a configuration that ASH supports only in part. The notices are listed worst first.

- **Unsupported:** This x86-64 processor lacks instructions the installed polars runtime is built for, and polars warns that running on it will likely crash.
  - Found: avx2, bmi2 and fma are missing (polars-runtime-32 1.44.2).
  - Upgrade paths on this machine:
    - Add polars' compatibility runtime (its rtcompat extra) to ASH's environment, at the polars version ASH uses.
  - Upgrade paths elsewhere (another machine or operating system):
    - Run ASH on an arm64 machine: Linux on arm64 or a Mac with Apple silicon.
    - Run the scan in CI on a hosted runner; ASH's reusable GitHub workflow runs on ubuntu-latest by default.
  - [Details](https://awslabs.github.io/automated-security-helper/how-to/supported-configurations/#host-cpu-below-polars-runtime)
- **Degraded:** Abstract Unix sockets and signals to processes outside the sandbox are not restricted, because the kernel's Landlock ABI is below 6.
  - Found: Landlock ABI 5.
  - Upgrade paths on this machine:
    - Use a Linux kernel whose Landlock ABI is 6 or later, or the bwrap backend.
  - [Details](https://awslabs.github.io/automated-security-helper/how-to/supported-configurations/#host-sandbox-landlock-below-6)
- **Polyfilled:** GuardDog runs inside ASH's sandbox-exec confinement instead of its own kernel sandbox. [Details](https://awslabs.github.io/automated-security-helper/how-to/supported-configurations/#scanner-guarddog-sandbox-replaced)

### Incomplete coverage

Targets left unevaluated:

- **cfn-nag**: evaluated 0 of 1 target(s); 1 could not be evaluated

**Scanners needing attention:** cfn-nag, npm-audit. Check their dependencies and execution logs.

### Top 4 hotspots

Files with the most actionable findings.

| Finding count | File location |
| ---: | --- |
| 2 | infra/main.tf |
| 2 | requirements.txt |
| 1 | app/app.py |
| 1 | Dockerfile |

## Detailed findings

Showing 6 of 6 actionable findings, highest severity first.

<details>
<summary>1. CRITICAL · CVE-2018-18074-requests · requirements.txt:1</summary>

### Finding 1: CVE-2018-18074-requests

- Severity: CRITICAL
- Scanner: grype
- Rule ID: CVE-2018-18074-requests
- Location: requirements.txt:1
- CVE: CVE-2018-18074

A critical vulnerability in requests 2.19.1 (fixed in 2.20.0) was found at requirements.txt

</details>

<details>
<summary>2. HIGH · B602 · app/app.py:9</summary>

### Finding 2: B602

- Severity: HIGH
- Scanner: bandit
- Rule ID: B602
- Location: app/app.py:9

subprocess call with shell=True identified, security issue.

Code snippet:

```
return subprocess.run(f"pg_dump orders --where id={customer_id}", shell=True)
```

</details>

<details>
<summary>3. HIGH · CKV_AWS_20 · infra/main.tf:6-9</summary>

### Finding 3: CKV\_AWS\_20

- Severity: HIGH
- Scanner: checkov
- Rule ID: CKV\_AWS\_20
- Location: infra/main.tf:6-9

S3 Bucket has an ACL defined which allows public READ access.

</details>

<details>
<summary>4. MEDIUM · CKV_DOCKER_8 · Dockerfile:5</summary>

### Finding 4: CKV\_DOCKER\_8

- Severity: MEDIUM
- Scanner: checkov
- Rule ID: CKV\_DOCKER\_8
- Location: Dockerfile:5

Ensure the last USER is not root

</details>

<details>
<summary>5. MEDIUM · CKV_AWS_18 · infra/main.tf:2-4</summary>

### Finding 5: CKV\_AWS\_18

- Severity: MEDIUM
- Scanner: checkov
- Rule ID: CKV\_AWS\_18
- Location: infra/main.tf:2-4

Ensure the S3 bucket has access logging enabled

</details>

<details>
<summary>6. MEDIUM · CVE-2023-32681-requests · requirements.txt:1</summary>

### Finding 6: CVE-2023-32681-requests

- Severity: MEDIUM
- Scanner: grype
- Rule ID: CVE-2023-32681-requests
- Location: requirements.txt:1
- CVE: CVE-2023-32681

A medium vulnerability in requests 2.19.1 (fixed in 2.31.0) was found at requirements.txt

</details>

<details>
<summary>Scan metadata</summary>

## Scan metadata

- Project: ASH
- Scan executed: 2026-01-15T12:00:00+00:00
- Report generated: 2026-01-15T12:00:42+00:00
- ASH version: <ASH_VERSION>

</details>

*Report generated by [Automated Security Helper (ASH)](https://github.com/awslabs/automated-security-helper) at 2026-01-15T12:00:42+00:00*

> <sub>Built with <3 at Amazon Web Services</sub>
