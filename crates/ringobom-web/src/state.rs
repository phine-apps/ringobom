use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use ringobom_core::collectors::{CommandRunner, SystemCommandRunner};
use ringobom_core::config::Config;
use ringobom_core::model::{HostInfo, Snapshot};
use ringobom_core::updates::HttpClient;
use serde::{Deserialize, Serialize};

use crate::error::ApiError;
use crate::security::generate_csrf_token;

pub const MAX_SNAPSHOTS: usize = 16;
pub const MAX_UPLOAD_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotOrigin {
    File,
    LiveScan,
    Upload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotCounts {
    pub components: usize,
    pub launch_agents: usize,
    pub pkg_receipts: usize,
    pub editor_extensions: usize,
    pub projects: usize,
    pub mcp_servers: usize,
    pub agent_skills: usize,
    pub hook_files: usize,
    pub instruction_files: usize,
    pub findings: usize,
    pub warnings: usize,
}

impl SnapshotCounts {
    pub fn from_snapshot(s: &Snapshot) -> Self {
        Self {
            components: s.components.len(),
            launch_agents: s.launch_agents.len(),
            pkg_receipts: s.pkg_receipts.len(),
            editor_extensions: s.editor_extensions.len(),
            projects: s.projects.len(),
            mcp_servers: s.mcp_servers.len(),
            agent_skills: s.agent_skills.len(),
            hook_files: s.hook_files.len(),
            instruction_files: s.instruction_files.len(),
            findings: s.findings.len(),
            warnings: s.warnings.len(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub id: String,
    pub label: String,
    pub origin: SnapshotOrigin,
    pub generated_at: DateTime<Utc>,
    pub host: HostInfo,
    pub counts: SnapshotCounts,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub meta: SnapshotMeta,
    pub snapshot: Arc<Snapshot>,
}

#[derive(Debug, Default)]
pub struct SnapshotStore {
    next_seq: u64,
    entries: Vec<StoredSnapshot>,
    default_snapshot_id: Option<String>,
}

impl SnapshotStore {
    pub fn insert(
        &mut self,
        label: String,
        origin: SnapshotOrigin,
        mut snapshot: Snapshot,
        make_default: bool,
    ) -> SnapshotMeta {
        snapshot.normalize();
        self.next_seq += 1;
        let id = format!("snap-{}", self.next_seq);
        let meta = SnapshotMeta {
            id: id.clone(),
            label,
            origin,
            generated_at: snapshot.generated_at,
            host: snapshot.host.clone(),
            counts: SnapshotCounts::from_snapshot(&snapshot),
        };

        if self.entries.len() >= MAX_SNAPSHOTS {
            // Evict the oldest snapshot that is not the current default.
            let evict_idx = self
                .entries
                .iter()
                .position(|e| self.default_snapshot_id.as_deref() != Some(e.meta.id.as_str()))
                .unwrap_or(0);
            self.entries.remove(evict_idx);
        }

        self.entries.push(StoredSnapshot {
            meta: meta.clone(),
            snapshot: Arc::new(snapshot),
        });

        if make_default || self.default_snapshot_id.is_none() {
            self.default_snapshot_id = Some(id);
        }
        meta
    }

    pub fn default_id(&self) -> Option<String> {
        self.default_snapshot_id.clone()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn list(&self) -> (Option<String>, Vec<SnapshotMeta>) {
        (
            self.default_snapshot_id.clone(),
            self.entries.iter().map(|e| e.meta.clone()).collect(),
        )
    }

    pub fn resolve(&self, requested_id: Option<&str>) -> Result<StoredSnapshot, ApiError> {
        let target_id = match requested_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => id,
            None => self
                .default_snapshot_id
                .as_deref()
                .ok_or_else(ApiError::no_snapshot)?,
        };
        self.get_exact(target_id)
    }

    pub fn get_exact(&self, id: &str) -> Result<StoredSnapshot, ApiError> {
        self.entries
            .iter()
            .find(|e| e.meta.id == id)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("snapshot '{id}' not found")))
    }
}

/// Panic-safe RAII guard ensuring only one blocking scan or update check runs at a time.
pub struct InFlightGuard {
    flag: Arc<AtomicBool>,
}

impl InFlightGuard {
    pub fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self {
                flag: Arc::clone(flag),
            })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<RwLock<SnapshotStore>>,
    pub config: Arc<Config>,
    pub home_dir: PathBuf,
    pub runner: Arc<dyn CommandRunner>,
    pub http_client: Option<Arc<dyn HttpClient>>,
    pub csrf_token: Arc<String>,
    pub live_scan_enabled: bool,
    pub expected_port: Option<u16>,
    pub scan_in_progress: Arc<AtomicBool>,
    pub updates_in_progress: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(config: Config, home_dir: PathBuf, live_scan_enabled: bool) -> anyhow::Result<Self> {
        let token = generate_csrf_token()?;
        Ok(Self {
            store: Arc::new(RwLock::new(SnapshotStore::default())),
            config: Arc::new(config),
            home_dir,
            runner: Arc::new(SystemCommandRunner::default()),
            http_client: None,
            csrf_token: Arc::new(token),
            live_scan_enabled,
            expected_port: None,
            scan_in_progress: Arc::new(AtomicBool::new(false)),
            updates_in_progress: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn with_initial_snapshot(
        self,
        label: impl Into<String>,
        origin: SnapshotOrigin,
        snapshot: Snapshot,
    ) -> Self {
        if let Ok(mut guard) = self.store.write() {
            guard.insert(label.into(), origin, snapshot, true);
        }
        self
    }

    pub fn with_runner(mut self, runner: Arc<dyn CommandRunner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn with_http_client(mut self, http_client: Arc<dyn HttpClient>) -> Self {
        self.http_client = Some(http_client);
        self
    }

    pub fn with_expected_port(mut self, port: Option<u16>) -> Self {
        self.expected_port = port;
        self
    }

    pub fn with_csrf_token(mut self, token: impl Into<String>) -> Self {
        self.csrf_token = Arc::new(token.into());
        self
    }
}
