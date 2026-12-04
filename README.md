# FACT Config Audit

FACT Config Audit is an early-stage plugin for auditing firmware configuration files in the Firmware Analysis and Comparison Tool (FACT). The current release uses YARA to run seven checks for explicitly configured settings in OpenSSH’s `sshd_config`. OpenSSH is the first configuration type supported by the project.

## Example finding

```json
{
  "is_ssh_config": true,
  "findings": [
    {
      "rule_id": "SSH_Permit_ROOT_Login",
      "finding": "PermitRootLogin yes",
      "severity": "medium",
      "confidence": "high",
      "description": "Root login explicitly permitted"
    }
  ]
}
```

Severity is assigned per rule. High confidence describes the match to the directive as written. Confirming effective settings or exploitability requires additional evidence. FACT summaries show the short finding text. Previously stored findings can still be read as strings.

## OpenSSH checks

| Directive | The plugin flags | Severity |
| --- | --- | --- |
| `PermitRootLogin` | `yes` | Medium |
| `PermitEmptyPasswords` | `yes` | High |
| `StrictModes` | `no` | Medium |
| `PasswordAuthentication` | `yes` | Medium |
| `Ciphers` | Selected CBC ciphers and RC4 variants | Medium |
| `KexAlgorithms` | `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, and `diffie-hellman-group-exchange-sha1` | Medium |
| `MACs` | Selected MD5-, SHA-1-, and RIPEMD-160-based HMACs and 64-bit UMACs | Medium |

All rules accept trailing inline comments and ignore fully commented-out directives. Algorithm rules check replacement, append (`+`), and prepend (`^`) lists and skip removal (`-`) lists. The [YARA signatures](signatures/ssh_config.yara) define the exact set of matched values.

## Installation and use

1. Place this repository in `src/plugins/analysis/fact_config_audit` inside a FACT checkout. The plugin uses FACT's `AnalysisPluginV0` interface and YARA addon.
2. Start or restart FACT so it discovers the plugin.
3. Select `fact_config_audit` during firmware analysis. Open the analysis result for an extracted `sshd_config` file to review its findings.

## Testing

The standalone test suite uses Python 3.12. Run it from a checkout named `fact_config_audit`, which allows the tests to resolve the plugin package imports.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest test/test_scanner.py test/test_yara_rules.py
```

The GitHub Actions workflow runs these scanner and signature tests. The plugin integration tests in `test/test_fact_config_audit.py` require FACT's test fixtures and are outside the current standalone CI job.

## Current limitations

- **Supported configuration types.** This release covers OpenSSH server configuration only. Support for other services and configuration formats is future work.
- **File discovery.** The scanner requires an extracted path whose basename is exactly `sshd_config`. It skips standard drop-ins such as `sshd_config.d/50-custom.conf`, custom config filenames, and client configuration such as `ssh_config`. The filename serves as the file type check, so a file with that name can qualify even if it is unrelated to OpenSSH.
- **File size.** Files larger than 1 MiB are skipped. The result still sets `is_ssh_config` to `true` and returns an empty findings list, which is also the result for a recognized file with zero matches.
- **Effective configuration.** The plugin scans each extracted file independently. It skips include resolution, directive precedence, `Match` evaluation, daemon defaults, and startup overrides. Settings may therefore be reported even if they are superseded or inactive. An omitted setting can still be enabled by default.
- **Syntax and implementation coverage.** The signatures recognize specific text patterns and provide only partial OpenSSH syntax coverage. They do not validate the whole file, evaluate algorithm wildcard expressions, or determine whether the target SSH version supports a listed algorithm. Other SSH implementations and settings outside the seven checks are beyond the current scope.
- **Finding detail.** Each matched rule yields one finding per file. Algorithm findings identify the matched category without listing individual algorithms, line numbers, or matching excerpts. File provenance comes from the surrounding FACT result.
- **Runtime validation.** The plugin does not run the daemon or query a live SSH service. Findings cannot establish that the service is running, that it advertises a listed algorithm, or that a directive is exploitable.
