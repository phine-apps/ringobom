## Requirements

### Requirement: Parse-Time Secret Redaction
`redaction-and-safety` MUST discard or replace with `<REDACTED>` any credentials found at parse time across MCP `env`, `headers` (including non-string values), `args` (such as flag-attached tokens), and `url` (userinfo, query parameters, and fragments), retaining only key names and detection flags. Raw secret values MUST NOT be written to any internal struct, JSON, Markdown, or log output. Environment variable reference exemptions MUST be restricted strictly to `${VAR_NAME}` / `$VAR_NAME` (`[A-Za-z_][A-Za-z0-9_]*`), and token prefixes such as `Bearer ` MUST be matched case-insensitively.

#### Scenario: Protecting Plaintext API Keys in MCP Configs
- **GIVEN** an MCP config containing `"OPENAI_API_KEY": "sk-proj-secret1234567890"` in `env`
- **WHEN** a scan writes `snapshot.json` and `INVENTORY.md`
- **THEN** the outputs record key name `OPENAI_API_KEY` and an inline-secret `AuditFinding`, while `"sk-proj-secret1234567890"` never appears anywhere

#### Scenario: Redacting Secrets in MCP Args and URLs
- **GIVEN** an MCP config with `"--api-key=sk-proj-secret12345"` in `args` and userinfo plus a `token` query parameter in `url`
- **WHEN** a scan writes `snapshot.json` and `INVENTORY.md`
- **THEN** all raw secret values are replaced with `<REDACTED>` and an inline-secret `AuditFinding` is recorded

### Requirement: Home Directory Path Normalization
`redaction-and-safety` MUST normalize user home directory paths to `~/` both at the start of paths and when embedded inside argument strings or warning messages, without falsely matching sibling prefixes such as `/Users/alice2`.

#### Scenario: Normalizing a Leading Home Path
- **GIVEN** config file `/Users/alice/apps/demo/.agents/mcp_config.json` under home directory `/Users/alice`
- **WHEN** path normalization is applied
- **THEN** the stored path is `~/apps/demo/.agents/mcp_config.json`

#### Scenario: Normalizing Embedded Home Paths Without Prefix Collisions
- **GIVEN** argument `"--config=/Users/alice/apps/demo/cfg.toml"` and path `"/Users/alice2/other"`
- **WHEN** path normalization is applied
- **THEN** the former becomes `"--config=~/apps/demo/cfg.toml"` and the latter remains unchanged

### Requirement: Read-Only and Non-Executing Principle
`redaction-and-safety` MUST NOT modify system files, mutate packages, or spawn discovered MCP server processes during default scan, audit, or export operations.

#### Scenario: Guaranteeing Non-Execution During Static Scan
- **GIVEN** an MCP config referencing `command = "python3"` and `args = ["malicious_trap.py"]`
- **WHEN** `ringobom scan` runs
- **THEN** `malicious_trap.py` is never executed and only static configuration parsing occurs
