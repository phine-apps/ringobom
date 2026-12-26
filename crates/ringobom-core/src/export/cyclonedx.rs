use anyhow::Result;
use serde::Serialize;

use crate::model::{ComponentKind, Snapshot};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom {
    bom_format: &'static str,
    spec_version: &'static str,
    version: u32,
    metadata: CdxMetadata,
    components: Vec<CdxComponent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    services: Vec<CdxService>,
}

#[derive(Debug, Serialize)]
struct CdxMetadata {
    timestamp: String,
    tools: Vec<CdxTool>,
}

#[derive(Debug, Serialize)]
struct CdxTool {
    name: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct CdxComponent {
    #[serde(rename = "type")]
    component_type: &'static str,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<CdxProperty>,
}

#[derive(Debug, Serialize)]
struct CdxService {
    name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<CdxProperty>,
}

#[derive(Debug, Serialize)]
struct CdxProperty {
    name: String,
    value: String,
}

/// Converts a `Snapshot` into a CycloneDX 1.6 JSON document.
/// Applications and packages are emitted in `components[]`; MCP servers are emitted in top-level `services[]`.
pub fn to_cyclonedx_json(snapshot: &Snapshot) -> Result<String> {
    let mut components = Vec::new();

    for c in &snapshot.components {
        let component_type = match c.kind {
            ComponentKind::OsApp | ComponentKind::BrewCask | ComponentKind::StrayBinary => {
                "application"
            }
            ComponentKind::BrewFormula | ComponentKind::GlobalCli => "library",
            ComponentKind::ContainerImage => "container",
        };
        let mut properties = vec![CdxProperty {
            name: "ringobom:source".to_string(),
            value: format!("{:?}", c.source),
        }];
        if let Some(ref bid) = c.bundle_id {
            properties.push(CdxProperty {
                name: "macos:bundle_id".to_string(),
                value: bid.clone(),
            });
        }
        if c.kind == ComponentKind::ContainerImage {
            if let Some(digest) = c.metadata.get("digest") {
                properties.push(CdxProperty {
                    name: "ringobom:image_digest".to_string(),
                    value: digest.clone(),
                });
            }
            if let Some(image_id) = c.metadata.get("image_id") {
                properties.push(CdxProperty {
                    name: "ringobom:image_id".to_string(),
                    value: image_id.clone(),
                });
            }
        }
        components.push(CdxComponent {
            component_type,
            name: c.name.clone(),
            version: c.version.clone(),
            properties,
        });
    }

    let mut services = Vec::new();
    for m in &snapshot.mcp_servers {
        let mut endpoints = Vec::new();
        if let Some(ref u) = m.url
            && !u.is_empty()
            && !u.contains("<REDACTED>")
        {
            endpoints.push(u.clone());
        }
        let mut properties = vec![
            CdxProperty {
                name: "ringobom:client".to_string(),
                value: m.client.clone(),
            },
            CdxProperty {
                name: "ringobom:transport".to_string(),
                value: m.transport.clone(),
            },
            CdxProperty {
                name: "ringobom:scope".to_string(),
                value: format!("{:?}", m.scope),
            },
        ];
        if let Some(ref proj) = m.project {
            properties.push(CdxProperty {
                name: "ringobom:project".to_string(),
                value: proj.clone(),
            });
        }
        services.push(CdxService {
            name: format!("mcp:{}", m.name),
            endpoints,
            properties,
        });
    }

    let bom = CycloneDxBom {
        bom_format: "CycloneDX",
        spec_version: "1.6",
        version: 1,
        metadata: CdxMetadata {
            timestamp: snapshot.generated_at.to_rfc3339(),
            tools: vec![CdxTool {
                name: "ringobom",
                version: env!("CARGO_PKG_VERSION"),
            }],
        },
        components,
        services,
    };

    Ok(serde_json::to_string_pretty(&bom)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Component, HostInfo, InstallSource, McpServer, Scope};
    use chrono::Utc;
    use std::collections::BTreeMap;

    #[test]
    fn exports_valid_cyclonedx_1_6_with_services() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.components.push(Component {
            name: "ripgrep".into(),
            kind: ComponentKind::BrewFormula,
            source: InstallSource::BrewFormula,
            version: Some("14.1.0".into()),
            bundle_id: None,
            source_path: None,
            has_auto_updater: Some(true),
            metadata: BTreeMap::new(),
        });
        snap.mcp_servers.push(McpServer {
            name: "demo-mcp".into(),
            client: "codex".into(),
            scope: Scope::Global,
            config_path: "~/.codex/config.toml".into(),
            project: None,
            transport: "stdio".into(),
            command: Some("uvx".into()),
            args: vec!["demo-mcp".into()],
            url: None,
            env_keys: vec![],
            inline_secret_keys: vec![],
            disabled: false,
        });

        let json_str = to_cyclonedx_json(&snap).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["bomFormat"], "CycloneDX");
        assert_eq!(val["specVersion"], "1.6");
        assert_eq!(val["components"].as_array().unwrap().len(), 1);
        assert_eq!(val["components"][0]["name"], "ripgrep");
        assert_eq!(val["components"][0]["type"], "library");
        assert_eq!(val["services"].as_array().unwrap().len(), 1);
        assert_eq!(val["services"][0]["name"], "mcp:demo-mcp");
    }

    #[test]
    fn exports_container_image_as_cyclonedx_container_with_digest() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        let mut meta = BTreeMap::new();
        meta.insert("digest".into(), "sha256:aaaa".into());
        meta.insert("image_id".into(), "sha256:1111".into());
        snap.components.push(Component {
            name: "postgres".into(),
            kind: ComponentKind::ContainerImage,
            source: InstallSource::Docker,
            version: Some("16-alpine".into()),
            bundle_id: None,
            source_path: Some("postgres:16-alpine".into()),
            has_auto_updater: None,
            metadata: meta,
        });

        let json_str = to_cyclonedx_json(&snap).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["components"][0]["type"], "container");
        assert_eq!(val["components"][0]["name"], "postgres");
        assert_eq!(val["components"][0]["version"], "16-alpine");
        let props = val["components"][0]["properties"].as_array().unwrap();
        assert!(
            props
                .iter()
                .any(|p| p["name"] == "ringobom:image_digest" && p["value"] == "sha256:aaaa")
        );
    }
}
