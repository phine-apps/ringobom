use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::Deserialize;

use crate::DEFAULT_AI_CLIENTS_YAML;
use crate::collectors::{Collector, CollectorContext};
use crate::config::Config;
use crate::model::{AgentSkill, HookFile, InstructionFile, McpServer, Scope, Snapshot};
use crate::redact::{
    json_value_to_inspectable, normalize_home_path, redact_arg_or_url, redact_args, redact_env_map,
};

pub struct AiAgentCollector;

#[derive(Debug, Deserialize)]
pub struct AiClientsRuleSet {
    #[serde(default)]
    pub global_clients: Vec<GlobalClientRule>,
    #[serde(default)]
    pub project_patterns: ProjectPatterns,
}

#[derive(Debug, Deserialize)]
pub struct GlobalClientRule {
    pub id: String,
    #[serde(default)]
    pub mcp_configs: Vec<String>,
    #[serde(default = "default_mcp_key")]
    pub mcp_json_key: String,
    #[serde(default)]
    pub skill_dirs: Vec<String>,
    #[serde(default)]
    pub hook_files: Vec<String>,
    #[serde(default)]
    pub instruction_files: Vec<String>,
}

fn default_mcp_key() -> String {
    "mcpServers".to_string()
}

#[derive(Debug, Default, Deserialize)]
pub struct ProjectPatterns {
    #[serde(default)]
    pub mcp_configs: Vec<String>,
    #[serde(default)]
    pub skill_dirs: Vec<String>,
    #[serde(default)]
    pub hook_files: Vec<String>,
    #[serde(default)]
    pub instruction_files: Vec<String>,
}

impl AiAgentCollector {
    pub fn load_rules(override_path: Option<&Path>) -> Result<AiClientsRuleSet> {
        if let Some(path) = override_path
            && path.exists()
        {
            let raw = fs::read_to_string(path)?;
            return Ok(serde_yaml::from_str(&raw)?);
        }
        Ok(serde_yaml::from_str(DEFAULT_AI_CLIENTS_YAML)?)
    }

    pub fn parse_mcp_config_file(
        path: &Path,
        client: &str,
        scope: Scope,
        project: Option<&str>,
        key_hint: &str,
        home_dir: &Path,
    ) -> Result<Vec<McpServer>> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("toml") => {
                Self::parse_mcp_toml_file(path, client, scope, project, key_hint, home_dir)
            }
            Some("json") => {
                Self::parse_mcp_json_file(path, client, scope, project, key_hint, home_dir)
            }
            _ => Ok(Vec::new()),
        }
    }

    pub fn parse_mcp_json_file(
        path: &Path,
        client: &str,
        scope: Scope,
        project: Option<&str>,
        json_key: &str,
        home_dir: &Path,
    ) -> Result<Vec<McpServer>> {
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let doc = serde_json::from_str::<serde_json::Value>(&raw)?;

        let servers_obj = doc
            .get(json_key)
            .and_then(|v| v.as_object())
            .or_else(|| doc.get("mcpServers").and_then(|v| v.as_object()))
            .or_else(|| doc.get("servers").and_then(|v| v.as_object()));

        let Some(servers_obj) = servers_obj else {
            return Ok(Vec::new());
        };

        let norm_config = normalize_home_path(&path.to_string_lossy(), home_dir);
        let mut out = Vec::new();

        for (name, cfg) in servers_obj {
            let command = cfg
                .get("command")
                .and_then(|v| v.as_str())
                .map(|c| normalize_home_path(c, home_dir));
            let raw_args: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let (args, mut arg_secrets) = redact_args(&raw_args, home_dir);

            let (url, mut url_secrets) = match cfg.get("url").and_then(|v| v.as_str()) {
                Some(raw_url) => {
                    let (clean, found) = redact_arg_or_url(raw_url, home_dir);
                    (Some(clean), found)
                }
                None => (None, Vec::new()),
            };

            let disabled = cfg
                .get("disabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let transport = if url.is_some() {
                "http".to_string()
            } else {
                "stdio".to_string()
            };

            // Inspect both string and non-string entries in `env` and `headers`.
            let mut owned_pairs: Vec<(String, String)> = Vec::new();
            for field in ["env", "headers"] {
                if let Some(obj) = cfg.get(field).and_then(|v| v.as_object()) {
                    for (k, v) in obj {
                        owned_pairs.push((k.clone(), json_value_to_inspectable(v)));
                    }
                }
            }
            let mut redacted =
                redact_env_map(owned_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            redacted.inline_secret_keys.append(&mut arg_secrets);
            redacted.inline_secret_keys.append(&mut url_secrets);
            redacted.inline_secret_keys.sort();
            redacted.inline_secret_keys.dedup();

            out.push(McpServer {
                name: name.clone(),
                client: client.to_string(),
                scope,
                config_path: norm_config.clone(),
                project: project.map(ToString::to_string),
                transport,
                command,
                args,
                url,
                env_keys: redacted.env_keys,
                inline_secret_keys: redacted.inline_secret_keys,
                disabled,
            });
        }

        Ok(out)
    }

    pub fn parse_mcp_toml_file(
        path: &Path,
        client: &str,
        scope: Scope,
        project: Option<&str>,
        table_key: &str,
        home_dir: &Path,
    ) -> Result<Vec<McpServer>> {
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let doc = toml::from_str::<toml::Value>(&raw)?;

        let servers_tbl = doc
            .get(table_key)
            .and_then(|v| v.as_table())
            .or_else(|| doc.get("mcp_servers").and_then(|v| v.as_table()))
            .or_else(|| doc.get("mcpServers").and_then(|v| v.as_table()));

        let Some(servers_tbl) = servers_tbl else {
            return Ok(Vec::new());
        };

        let norm_config = normalize_home_path(&path.to_string_lossy(), home_dir);
        let mut out = Vec::new();

        for (name, cfg) in servers_tbl {
            let Some(tbl) = cfg.as_table() else {
                continue;
            };

            let command = tbl
                .get("command")
                .and_then(|v| v.as_str())
                .map(|c| normalize_home_path(c, home_dir));
            let raw_args: Vec<String> = tbl
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let (args, mut arg_secrets) = redact_args(&raw_args, home_dir);

            let (url, mut url_secrets) = match tbl.get("url").and_then(|v| v.as_str()) {
                Some(raw_url) => {
                    let (clean, found) = redact_arg_or_url(raw_url, home_dir);
                    (Some(clean), found)
                }
                None => (None, Vec::new()),
            };

            let disabled = tbl
                .get("disabled")
                .and_then(|v| v.as_bool())
                .or_else(|| tbl.get("enabled").and_then(|v| v.as_bool()).map(|e| !e))
                .unwrap_or(false);

            let transport = if url.is_some() {
                "http".to_string()
            } else {
                "stdio".to_string()
            };

            let mut owned_pairs: Vec<(String, String)> = Vec::new();
            for field in ["env", "headers", "http_headers"] {
                if let Some(sub) = tbl.get(field).and_then(|v| v.as_table()) {
                    for (k, v) in sub {
                        let val_str = match v {
                            toml::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        owned_pairs.push((k.clone(), val_str));
                    }
                }
            }
            let mut redacted =
                redact_env_map(owned_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            redacted.inline_secret_keys.append(&mut arg_secrets);
            redacted.inline_secret_keys.append(&mut url_secrets);
            redacted.inline_secret_keys.sort();
            redacted.inline_secret_keys.dedup();

            out.push(McpServer {
                name: name.clone(),
                client: client.to_string(),
                scope,
                config_path: norm_config.clone(),
                project: project.map(ToString::to_string),
                transport,
                command,
                args,
                url,
                env_keys: redacted.env_keys,
                inline_secret_keys: redacted.inline_secret_keys,
                disabled,
            });
        }

        Ok(out)
    }

    fn collect_skills_in_dir(
        dir: &Path,
        scope: Scope,
        project: Option<&str>,
        home_dir: &Path,
    ) -> Vec<AgentSkill> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            out.push(AgentSkill {
                name: name.to_string(),
                scope,
                path: normalize_home_path(&path.to_string_lossy(), home_dir),
                project: project.map(ToString::to_string),
            });
        }
        out
    }
}

impl Collector for AiAgentCollector {
    fn name(&self) -> &'static str {
        "ai_agent"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let override_path = ctx
            .config
            .ai_clients_override
            .as_deref()
            .map(|p| Config::expand_tilde(p, &ctx.home_dir));
        let rules = Self::load_rules(override_path.as_deref())?;

        for client in &rules.global_clients {
            for raw_cfg in &client.mcp_configs {
                let path = Config::expand_tilde(raw_cfg, &ctx.home_dir);
                if path.exists() {
                    match Self::parse_mcp_config_file(
                        &path,
                        &client.id,
                        Scope::Global,
                        None,
                        &client.mcp_json_key,
                        &ctx.home_dir,
                    ) {
                        Ok(servers) => snapshot.mcp_servers.extend(servers),
                        Err(err) => {
                            let norm = normalize_home_path(&path.to_string_lossy(), &ctx.home_dir);
                            snapshot
                                .warnings
                                .push(format!("failed to parse MCP config '{norm}': {err}"));
                        }
                    }
                }
            }

            for raw_skill_dir in &client.skill_dirs {
                let dir = Config::expand_tilde(raw_skill_dir, &ctx.home_dir);
                snapshot.agent_skills.extend(Self::collect_skills_in_dir(
                    &dir,
                    Scope::Global,
                    None,
                    &ctx.home_dir,
                ));
            }

            for raw_hook in &client.hook_files {
                let path = Config::expand_tilde(raw_hook, &ctx.home_dir);
                if path.exists() {
                    snapshot.hook_files.push(HookFile {
                        scope: Scope::Global,
                        path: normalize_home_path(&path.to_string_lossy(), &ctx.home_dir),
                        project: None,
                    });
                }
            }

            for raw_inst in &client.instruction_files {
                let path = Config::expand_tilde(raw_inst, &ctx.home_dir);
                if path.exists() {
                    snapshot.instruction_files.push(InstructionFile {
                        scope: Scope::Global,
                        path: normalize_home_path(&path.to_string_lossy(), &ctx.home_dir),
                        project: None,
                    });
                }
            }
        }

        let project_dirs: Vec<(String, std::path::PathBuf)> = snapshot
            .projects
            .iter()
            .map(|p| (p.name.clone(), Config::expand_tilde(&p.path, &ctx.home_dir)))
            .collect();

        for (project_name, project_dir) in project_dirs {
            for rel_mcp in &rules.project_patterns.mcp_configs {
                let path = project_dir.join(rel_mcp);
                if path.exists() {
                    match Self::parse_mcp_config_file(
                        &path,
                        "project",
                        Scope::Project,
                        Some(&project_name),
                        "mcpServers",
                        &ctx.home_dir,
                    ) {
                        Ok(servers) => snapshot.mcp_servers.extend(servers),
                        Err(err) => {
                            let norm = normalize_home_path(&path.to_string_lossy(), &ctx.home_dir);
                            snapshot
                                .warnings
                                .push(format!("failed to parse MCP config '{norm}': {err}"));
                        }
                    }
                }
            }

            for rel_skill_dir in &rules.project_patterns.skill_dirs {
                let dir = project_dir.join(rel_skill_dir);
                snapshot.agent_skills.extend(Self::collect_skills_in_dir(
                    &dir,
                    Scope::Project,
                    Some(&project_name),
                    &ctx.home_dir,
                ));
            }

            for rel_hook in &rules.project_patterns.hook_files {
                let path = project_dir.join(rel_hook);
                if path.exists() {
                    snapshot.hook_files.push(HookFile {
                        scope: Scope::Project,
                        path: normalize_home_path(&path.to_string_lossy(), &ctx.home_dir),
                        project: Some(project_name.clone()),
                    });
                }
            }

            for rel_inst in &rules.project_patterns.instruction_files {
                let path = project_dir.join(rel_inst);
                if path.exists() {
                    snapshot.instruction_files.push(InstructionFile {
                        scope: Scope::Project,
                        path: normalize_home_path(&path.to_string_lossy(), &ctx.home_dir),
                        project: Some(project_name.clone()),
                    });
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::{CommandError, CommandOutput, CommandRunner};
    use crate::model::{HostInfo, ProjectSummary};
    use chrono::Utc;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp_path(name: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ringobom_{}_{}_{name}", std::process::id(), id))
    }

    struct DummyRunner;
    impl CommandRunner for DummyRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
            Err(CommandError::NotFound)
        }
    }

    #[test]
    fn parses_mcp_json_and_redacts_env_args_and_urls() {
        let tmp = unique_tmp_path("mcp.json");
        let content = r#"{
          "mcpServers": {
            "sample-mcp": {
              "command": "python3",
              "args": [
                "--config=/Users/alice/apps/sample-app/cfg.toml",
                "--api-key=sk-proj-argsecret123456"
              ],
              "env": {
                "OPENAI_API_KEY": "sk-proj-secret1234567890",
                "NUMERIC_TOKEN": 1234567890,
                "SAFE_REF": "${SAFE_REF}"
              }
            }
          }
        }"#;
        fs::write(&tmp, content).unwrap();

        let servers = AiAgentCollector::parse_mcp_json_file(
            &tmp,
            "project",
            Scope::Project,
            Some("sample-app"),
            "mcpServers",
            &PathBuf::from("/Users/alice"),
        )
        .unwrap();

        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "sample-mcp");
        assert_eq!(
            servers[0].args,
            vec![
                "--config=~/apps/sample-app/cfg.toml",
                "--api-key=<REDACTED>"
            ]
        );
        assert!(
            servers[0]
                .inline_secret_keys
                .contains(&"OPENAI_API_KEY".to_string())
        );
        assert!(
            servers[0]
                .inline_secret_keys
                .contains(&"NUMERIC_TOKEN".to_string())
        );
        assert!(
            servers[0]
                .inline_secret_keys
                .contains(&"arg:api-key".to_string())
        );

        let dumped = serde_json::to_string(&servers).unwrap();
        assert!(!dumped.contains("sk-proj-secret1234567890"));
        assert!(!dumped.contains("sk-proj-argsecret123456"));
        assert!(!dumped.contains("1234567890"));

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn parses_codex_toml_mcp_servers() {
        let tmp = unique_tmp_path("codex.toml");
        let content = r#"
[mcp_servers.docs]
command = "npx"
args = ["-y", "@example/docs-mcp@1.0.0", "--token=ghp_1234567890abcdef"]
enabled = true

[mcp_servers.docs.env]
DOCS_API_KEY = "sk-proj-tomlsecret12345"
"#;
        fs::write(&tmp, content).unwrap();

        let servers = AiAgentCollector::parse_mcp_config_file(
            &tmp,
            "codex",
            Scope::Global,
            None,
            "mcp_servers",
            &PathBuf::from("/Users/alice"),
        )
        .unwrap();

        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "docs");
        assert_eq!(servers[0].client, "codex");
        assert!(!servers[0].disabled);
        assert!(
            servers[0]
                .inline_secret_keys
                .contains(&"DOCS_API_KEY".to_string())
        );
        assert!(
            servers[0]
                .inline_secret_keys
                .contains(&"arg:token".to_string())
        );

        let dumped = serde_json::to_string(&servers).unwrap();
        assert!(!dumped.contains("sk-proj-tomlsecret12345"));
        assert!(!dumped.contains("ghp_1234567890abcdef"));

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn records_warning_when_mcp_config_is_malformed() {
        let home = unique_tmp_path("malformed_home");
        let _ = fs::remove_dir_all(&home);
        let proj = home.join("apps").join("broken-mcp");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".mcp.json"), "{ not valid json").unwrap();

        let cfg = Config {
            ai_clients_override: None,
            ..Config::default()
        };
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.projects.push(ProjectSummary {
            name: "broken-mcp".into(),
            path: "~/apps/broken-mcp".into(),
            ecosystem: "rust-cargo".into(),
            lockfiles: vec![],
            dependency_count: None,
        });

        let ctx = CollectorContext {
            config: &cfg,
            home_dir: home.clone(),
            runner: &DummyRunner,
        };
        AiAgentCollector.collect(&ctx, &mut snap).unwrap();

        assert!(
            snap.warnings
                .iter()
                .any(|w| w.contains("~/apps/broken-mcp/.mcp.json"))
        );

        let empty_cfg = home.join("empty.json");
        fs::write(&empty_cfg, "   \n").unwrap();
        let empty_res = AiAgentCollector::parse_mcp_json_file(
            &empty_cfg,
            "vscode",
            Scope::Global,
            None,
            "servers",
            &home,
        )
        .unwrap();
        assert!(empty_res.is_empty());

        let _ = fs::remove_dir_all(&home);
    }
}
