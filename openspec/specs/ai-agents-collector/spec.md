## Requirements

### Requirement: Declarative YAML Rules for AI Client Discovery
`ai-agents-collector` SHALL discover global AI client configs (Claude Desktop, Claude Code, Cursor, VS Code, Gemini CLI, Codex, etc.) and project-local configs (`.agents/`, `.mcp.json`, etc.) based on embedded default rules (`rules/ai_clients.yaml`) with optional user overrides.

#### Scenario: Collecting Global and Project-Local MCP Configs
- **GIVEN** a global Claude config and a project-local `.agents/mcp_config.json` exist
- **WHEN** the AI agent collector runs
- **THEN** MCP servers from both sources are collected with `scope = global` and `scope = project` respectively

### Requirement: Static Collection of Skills, Hooks, and Instruction Files
`ai-agents-collector` SHALL inventory global and project-local skill definitions (`skills/`), hook configurations (`hooks.json`, etc.), and instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, etc.) with `~`-normalized paths and scopes.

#### Scenario: Collecting Project-Local .agents Assets
- **GIVEN** `sample-app/.agents/` contains `mcp_config.json`, `hooks.json`, `skills/`, and `AGENTS.md`
- **WHEN** the AI agent collector runs
- **THEN** MCP servers, hook configs, skills, and instruction files are each categorized and recorded

### Requirement: Static Risk Inspection of MCP Servers
`ai-agents-collector` SHALL statically inspect collected MCP server configurations and report `AuditFinding` entries for:
- Unpinned execution such as `npx -y` or `@latest`
- Plaintext API keys or tokens embedded in config files
- Missing local scripts or target commands

#### Scenario: Warning on Unpinned MCP Versions
- **GIVEN** an MCP config with `command = "npx"` and `args = ["-y", "@example/mcp-server@latest"]`
- **WHEN** AI agent collection and audit run
- **THEN** an `AuditFinding` for `unpinned_mcp_version` with severity `MEDIUM` or higher is recorded
