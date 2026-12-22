## ADDED Requirements

### Requirement: Parse-Time Secret Redaction
`redaction-and-safety` MUST discard credentials at parse time when reading MCP `env`, HTTP headers, or other config fields (keys containing `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `AUTHORIZATION`, etc., or values matching known token formats), retaining only key names and a `has_inline_secret = true` flag. Raw secret values MUST NOT be written to any internal struct, JSON, Markdown, or log output.

#### Scenario: Protecting Plaintext API Keys in MCP Configs
- **GIVEN** an MCP config file containing `"OPENAI_API_KEY": "sk-proj-secret1234567890"` in `env`
- **WHEN** a scan runs and writes `snapshot.json` and `INVENTORY.md`
- **THEN** the outputs record key name `OPENAI_API_KEY` and a plaintext-secret `AuditFinding`, while `"sk-proj-secret1234567890"` never appears anywhere

### Requirement: Home Directory Path Normalization
`redaction-and-safety` MUST normalize all absolute user home directory paths (e.g., `/Users/alice/...`) in outputs to `~/` to prevent exposing usernames and ensure reproducible outputs across machines.

#### Scenario: Replacing Home Directory Paths
- **GIVEN** config file `/Users/alice/apps/demo/.agents/mcp_config.json` under home directory `/Users/alice`
- **WHEN** path normalization is applied
- **THEN** the stored path becomes `~/apps/demo/.agents/mcp_config.json`

### Requirement: Read-Only and Non-Execution Policy
`redaction-and-safety` MUST NOT modify files on the target system, mutate package managers, or launch MCP server processes during default scan, audit, or export operations.

#### Scenario: Guaranteeing Non-Execution During Static Scans
- **GIVEN** an MCP config file containing `command = "python3"` and `args = ["malicious_trap.py"]`
- **WHEN** `ringobom scan` is executed
- **THEN** `malicious_trap.py` is never executed and only static config parsing completes
