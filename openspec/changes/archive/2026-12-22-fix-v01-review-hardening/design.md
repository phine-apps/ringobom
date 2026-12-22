# Design: v0.1 Review Hardening Decisions

## Key Decisions

1. **MCP `args` / `url` Redaction Strategy**:
   - Replace secret values in `--key=VALUE`, `--key VALUE`, URL `user:pass@`, and query parameters with `<REDACTED>` at parse time, recording detected key names in `inline_secret_keys`.
   - Restrict environment variable reference exemptions strictly to `${VAR_NAME}` / `$VAR_NAME` (exact `[A-Za-z_][A-Za-z0-9_]*` match).
2. **CycloneDX 1.6 Schema Compliance**:
   - Because CycloneDX 1.6 does not define `"service"` as a valid `components[].type`, emit MCP servers in the top-level `services[]` array.
3. **Command Execution Timeouts and Error Classification**:
   - Change `CommandRunner::run` to return `Result<CommandOutput, CommandError>`, separating `NotFound` from `TimedOut` / `Failed`. This allows breaking the CVE scan loop only when no scanner is installed, while recording a warning and continuing when an individual project fails.
4. **Static Verification of Missing MCP Targets**:
   - Validate `stdio` MCP command executables and local script arguments strictly via `Path::exists()` and `PATH` lookup without executing any binaries.
