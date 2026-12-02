# ASH security scan analysis

> [!CAUTION]
> **Scan incomplete**
>
> 6 actionable findings. Some inputs or scanners were not evaluated.
>
> **6 actionable** · 4 below threshold · 1 suppressed · 6/9 scanners completed
>
> Next action: Review findings, resolve coverage gaps, and scan again.

Project: ASH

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

## Technical analysis

Generated with Amazon Bedrock. Verify suggestions against the source findings.

[stubbed model response 7]

Built with <3 at Amazon Web Services
