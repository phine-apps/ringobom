## MODIFIED Requirements

### Requirement: Parse-Time Secret Redaction
`redaction-and-safety` MUST discard or replace with `<REDACTED>` at parse time any credentials found not only in MCP config `env` and `headers` (including non-string values), but also in `args` (such as flag-attached tokens) and `url` (userinfo and query parameters), retaining only key names and detection flags. Environment variable reference exemptions MUST be restricted strictly to `${VAR_NAME}` / `$VAR_NAME` (`[A-Za-z_][A-Za-z0-9_]*`), and token prefixes such as `Bearer ` MUST be matched case-insensitively.

#### Scenario: Redacting Secrets in MCP Args and URLs
- **GIVEN** an MCP config containing `"--api-key=sk-proj-secret12345"` in `args` and userinfo plus a `token` query parameter in `url`
- **WHEN** a scan is executed and `snapshot.json` and `INVENTORY.md` are written
- **THEN** all raw secret values are replaced with `<REDACTED>` and a plaintext-secret `AuditFinding` is recorded

### Requirement: Home Directory Path Normalization
`redaction-and-safety` MUST normalize user home directory paths to `~/` not only at the start of paths, but also when embedded inside argument strings and warning messages (while avoiding false prefix collisions such as `/Users/alice2`).

#### Scenario: Normalizing Embedded Home Paths in Arguments
- **GIVEN** argument `"--config=/Users/alice/apps/demo/cfg.toml"` and path `"/Users/alice2/other"`
- **WHEN** path normalization is applied
- **THEN** the former becomes `"--config=~/apps/demo/cfg.toml"` and the latter remains unchanged
