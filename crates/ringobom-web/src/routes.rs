use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ringobom_core::SCHEMA_VERSION;
use ringobom_core::audit::{AuditFilter, AuditSummary, filter_findings};
use ringobom_core::diff::diff_snapshots;
use ringobom_core::export::cyclonedx::to_cyclonedx_json;
use ringobom_core::export::markdown::to_markdown;
use ringobom_core::export::to_json_pretty;
use ringobom_core::graph::{GraphScope, WorkstationGraph, build_workstation_graph};
use ringobom_core::model::{
    AuditFinding, Component, ComponentKind, InstallSource, Severity, Snapshot,
};
use ringobom_core::query::{ComponentFilter, ComponentSortBy, SortOrder, query_components};
use ringobom_core::run_scan_with_runner;
use ringobom_core::search::{SearchLayer, SearchResponse, search_snapshot};
use ringobom_core::updates::{CurlHttpClient, UpdateReport, check_updates_with_clients};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiJson, ApiQuery, OptionalApiJson};
use crate::state::{AppState, InFlightGuard, MAX_UPLOAD_BYTES, SnapshotMeta, SnapshotOrigin};

#[derive(Debug, Serialize)]
pub struct HealthCapabilities {
    pub live_scan: bool,
    pub graph: bool,
}

#[derive(Debug, Serialize)]
pub struct HealthBusy {
    pub scan: bool,
    pub updates: bool,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub version: &'static str,
    pub schema_version: u32,
    pub default_snapshot_id: Option<String>,
    pub snapshot_count: usize,
    pub capabilities: HealthCapabilities,
    pub busy: HealthBusy,
}

pub async fn get_health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let store = state
        .store
        .read()
        .map_err(|_| ApiError::internal_error("snapshot store lock poisoned"))?;
    Ok(Json(HealthResponse {
        version: env!("CARGO_PKG_VERSION"),
        schema_version: SCHEMA_VERSION,
        default_snapshot_id: store.default_id(),
        snapshot_count: store.len(),
        capabilities: HealthCapabilities {
            live_scan: state.live_scan_enabled,
            graph: true,
        },
        busy: HealthBusy {
            scan: state.scan_in_progress.load(Ordering::Acquire),
            updates: state.updates_in_progress.load(Ordering::Acquire),
        },
    }))
}

#[derive(Debug, Serialize)]
pub struct SnapshotsListResponse {
    pub default_snapshot_id: Option<String>,
    pub snapshots: Vec<SnapshotMeta>,
}

pub async fn list_snapshots(
    State(state): State<AppState>,
) -> Result<Json<SnapshotsListResponse>, ApiError> {
    let store = state
        .store
        .read()
        .map_err(|_| ApiError::internal_error("snapshot store lock poisoned"))?;
    let (default_snapshot_id, snapshots) = store.list();
    Ok(Json(SnapshotsListResponse {
        default_snapshot_id,
        snapshots,
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct SnapshotIdQuery {
    pub snapshot_id: Option<String>,
}

fn serialize_arc_snapshot<S: serde::Serializer>(
    value: &Arc<Snapshot>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value.as_ref().serialize(serializer)
}

#[derive(Debug, Serialize)]
pub struct SnapshotDetailResponse {
    pub meta: SnapshotMeta,
    #[serde(serialize_with = "serialize_arc_snapshot")]
    pub snapshot: Arc<Snapshot>,
}

pub async fn get_snapshot(
    State(state): State<AppState>,
    ApiQuery(params): ApiQuery<SnapshotIdQuery>,
) -> Result<Json<SnapshotDetailResponse>, ApiError> {
    let stored = resolve_stored(&state, params.snapshot_id.as_deref())?;
    Ok(Json(SnapshotDetailResponse {
        meta: stored.meta,
        snapshot: stored.snapshot,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum UploadPayload {
    Wrapped {
        label: Option<String>,
        snapshot: Snapshot,
    },
    Raw(Snapshot),
}

const MAX_SNAPSHOT_LABEL_BYTES: usize = 256;

fn sanitize_snapshot_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SNAPSHOT_LABEL_BYTES));
    for ch in raw.trim().chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => continue,
            c => c,
        };
        if out.len() + mapped.len_utf8() > MAX_SNAPSHOT_LABEL_BYTES {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_string()
}

pub async fn upload_snapshot(
    State(state): State<AppState>,
    body: Body,
) -> Result<(StatusCode, Json<SnapshotMeta>), ApiError> {
    let bytes = to_bytes(body, MAX_UPLOAD_BYTES).await.map_err(|_| {
        ApiError::payload_too_large(format!(
            "Uploaded snapshot exceeds maximum allowed size of {} bytes",
            MAX_UPLOAD_BYTES
        ))
    })?;

    let payload: UploadPayload = serde_json::from_slice(&bytes).map_err(|e| {
        ApiError::invalid_snapshot(
            StatusCode::BAD_REQUEST,
            format!("invalid snapshot JSON: {e}"),
        )
    })?;

    let (label_opt, snapshot) = match payload {
        UploadPayload::Wrapped { label, snapshot } => (label, snapshot),
        UploadPayload::Raw(snapshot) => (None, snapshot),
    };

    if snapshot.schema_version != SCHEMA_VERSION {
        return Err(ApiError::invalid_snapshot(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "unsupported schema_version {} (expected {})",
                snapshot.schema_version, SCHEMA_VERSION
            ),
        ));
    }

    let label = label_opt
        .as_deref()
        .map(sanitize_snapshot_label)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "Uploaded ({})",
                snapshot.generated_at.format("%Y-%m-%d %H:%M UTC")
            )
        });

    let mut store = state
        .store
        .write()
        .map_err(|_| ApiError::internal_error("snapshot store lock poisoned"))?;
    let meta = store.insert(label, SnapshotOrigin::Upload, snapshot, false);
    Ok((StatusCode::CREATED, Json(meta)))
}

#[derive(Debug, Deserialize, Default)]
pub struct ScanRequest {
    #[serde(default)]
    pub with_cve: bool,
}

#[derive(Debug, Serialize)]
pub struct ScanResponse {
    pub meta: SnapshotMeta,
    pub warnings: Vec<String>,
}

pub async fn run_live_scan(
    State(state): State<AppState>,
    OptionalApiJson(body): OptionalApiJson<ScanRequest>,
) -> Result<(StatusCode, Json<ScanResponse>), ApiError> {
    if !state.live_scan_enabled {
        return Err(ApiError::forbidden(
            "Live scan is disabled (--no-live-scan)",
        ));
    }

    let guard = InFlightGuard::try_acquire(&state.scan_in_progress)
        .ok_or_else(|| ApiError::conflict("A live scan is already in progress"))?;

    let req = body.unwrap_or_default();
    let mut cfg = (*state.config).clone();
    cfg.with_cve = req.with_cve;
    let home_dir = state.home_dir.clone();
    let runner = Arc::clone(&state.runner);

    let snapshot = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        run_scan_with_runner(&cfg, home_dir, runner.as_ref())
    })
    .await
    .map_err(|e| ApiError::internal_error(format!("live scan task failed: {e}")))?
    .map_err(|e| ApiError::internal_error(format!("live scan failed: {e}")))?;

    let warnings = snapshot.warnings.clone();
    let label = format!(
        "Live Scan{} ({})",
        if req.with_cve { " + CVE" } else { "" },
        snapshot.generated_at.format("%H:%M:%S UTC")
    );

    let mut store = state
        .store
        .write()
        .map_err(|_| ApiError::internal_error("snapshot store lock poisoned"))?;
    let meta = store.insert(label, SnapshotOrigin::LiveScan, snapshot, true);
    Ok((StatusCode::CREATED, Json(ScanResponse { meta, warnings })))
}

#[derive(Debug, Deserialize, Default)]
pub struct ComponentsQuery {
    pub snapshot_id: Option<String>,
    pub kind: Option<String>,
    pub source: Option<String>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub order: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ComponentDto {
    pub entity_id: String,
    #[serde(flatten)]
    pub component: Component,
}

#[derive(Debug, Serialize)]
pub struct ComponentsResponse {
    pub total: usize,
    pub items: Vec<ComponentDto>,
}

pub async fn get_components(
    State(state): State<AppState>,
    ApiQuery(params): ApiQuery<ComponentsQuery>,
) -> Result<Json<ComponentsResponse>, ApiError> {
    let stored = resolve_stored(&state, params.snapshot_id.as_deref())?;
    let kind = parse_optional_enum::<ComponentKind>(params.kind.as_deref())?;
    let source = parse_optional_enum::<InstallSource>(params.source.as_deref())?;
    let sort_by = parse_optional_enum::<ComponentSortBy>(params.sort.as_deref())?
        .unwrap_or(ComponentSortBy::Default);
    let order =
        parse_optional_enum::<SortOrder>(params.order.as_deref())?.unwrap_or(SortOrder::Asc);

    let filter = ComponentFilter {
        kind,
        source,
        query: params.q,
    };

    let matched = query_components(&stored.snapshot.components, &filter, sort_by, order);
    let items: Vec<ComponentDto> = matched
        .into_iter()
        .map(|c| ComponentDto {
            entity_id: c.entity_id(),
            component: c.clone(),
        })
        .collect();

    Ok(Json(ComponentsResponse {
        total: items.len(),
        items,
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdatesRequest {
    pub snapshot_id: Option<String>,
    pub kind: Option<String>,
    pub source: Option<String>,
    pub q: Option<String>,
}

pub async fn run_updates_check(
    State(state): State<AppState>,
    OptionalApiJson(body): OptionalApiJson<UpdatesRequest>,
) -> Result<Json<UpdateReport>, ApiError> {
    let req = body.unwrap_or_default();
    let stored = resolve_stored(&state, req.snapshot_id.as_deref())?;
    let kind = parse_optional_enum::<ComponentKind>(req.kind.as_deref())?;
    let source = parse_optional_enum::<InstallSource>(req.source.as_deref())?;

    let guard = InFlightGuard::try_acquire(&state.updates_in_progress)
        .ok_or_else(|| ApiError::conflict("An update check is already in progress"))?;

    let filter = ComponentFilter {
        kind,
        source,
        query: req.q,
    };
    let snapshot = Arc::clone(&stored.snapshot);
    let runner = Arc::clone(&state.runner);
    let http_client = state.http_client.clone();

    let report = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let matched = query_components(
            &snapshot.components,
            &filter,
            ComponentSortBy::Default,
            SortOrder::Asc,
        );
        if let Some(http) = http_client {
            check_updates_with_clients(&matched, runner.as_ref(), http.as_ref())
        } else {
            let curl = CurlHttpClient::new(runner.as_ref());
            check_updates_with_clients(&matched, runner.as_ref(), &curl)
        }
    })
    .await
    .map_err(|e| ApiError::internal_error(format!("update check task failed: {e}")))?;

    Ok(Json(report))
}

#[derive(Debug, Deserialize, Default)]
pub struct AuditQuery {
    pub snapshot_id: Option<String>,
    pub severity: Option<String>,
    pub min_severity: Option<String>,
    pub category: Option<String>,
    pub rule_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AuditFindingDto {
    pub entity_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(flatten)]
    pub finding: AuditFinding,
}

#[derive(Debug, Serialize)]
pub struct AuditResponse {
    pub summary: AuditSummary,
    pub findings: Vec<AuditFindingDto>,
    pub hidden_count: usize,
}

pub async fn get_audit(
    State(state): State<AppState>,
    ApiQuery(params): ApiQuery<AuditQuery>,
) -> Result<Json<AuditResponse>, ApiError> {
    let stored = resolve_stored(&state, params.snapshot_id.as_deref())?;
    let severity = parse_optional_enum::<Severity>(params.severity.as_deref())?;
    let min_severity = parse_optional_enum::<Severity>(params.min_severity.as_deref())?;
    let res = filter_findings(
        &stored.snapshot,
        &AuditFilter {
            severity,
            min_severity,
            category: params.category,
            rule_id: params.rule_id,
        },
    );

    let findings = res
        .findings
        .into_iter()
        .map(|m| AuditFindingDto {
            entity_id: m.entity_id,
            target_entity_id: m.target_entity_id,
            finding: m.finding.clone(),
        })
        .collect();

    Ok(Json(AuditResponse {
        summary: res.summary,
        findings,
        hidden_count: res.hidden_count,
    }))
}

#[derive(Debug, Deserialize)]
pub struct DiffRequest {
    pub base_id: String,
    pub target_id: String,
}

pub async fn compute_diff(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<DiffRequest>,
) -> Result<Json<ringobom_core::model::DiffReport>, ApiError> {
    let (base, target) = {
        let store = state
            .store
            .read()
            .map_err(|_| ApiError::internal_error("snapshot store lock poisoned"))?;
        let base = store.get_exact(req.base_id.trim())?;
        let target = store.get_exact(req.target_id.trim())?;
        (base.snapshot, target.snapshot)
    };
    Ok(Json(diff_snapshots(&base, &target)))
}

#[derive(Debug, Deserialize, Default)]
pub struct ExportQuery {
    pub snapshot_id: Option<String>,
    pub format: Option<String>,
    #[serde(default)]
    pub download: bool,
}

pub async fn get_export(
    State(state): State<AppState>,
    ApiQuery(params): ApiQuery<ExportQuery>,
) -> Result<Response, ApiError> {
    let stored = resolve_stored(&state, params.snapshot_id.as_deref())?;
    let fmt = params
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cyclonedx")
        .to_ascii_lowercase();

    let (body, content_type, filename) = match fmt.as_str() {
        "cyclonedx" | "cdx" => (
            to_cyclonedx_json(&stored.snapshot)
                .map_err(|e| ApiError::internal_error(format!("cyclonedx export failed: {e}")))?,
            "application/json",
            "ringobom-sbom.cdx.json",
        ),
        "markdown" | "md" => (
            to_markdown(&stored.snapshot),
            "text/markdown; charset=utf-8",
            "INVENTORY.md",
        ),
        "json" => (
            to_json_pretty(&stored.snapshot)
                .map_err(|e| ApiError::internal_error(format!("json export failed: {e}")))?,
            "application/json",
            "snapshot.json",
        ),
        other => {
            return Err(ApiError::invalid_query(format!(
                "invalid export format '{other}' (expected cyclonedx, markdown, or json)"
            )));
        }
    };

    let disposition = if params.download {
        format!("attachment; filename=\"{filename}\"")
    } else {
        format!("inline; filename=\"{filename}\"")
    };

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }

    Ok((StatusCode::OK, headers, body).into_response())
}

#[derive(Debug, Deserialize, Default)]
pub struct SearchQuery {
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub q: String,
    pub layers: Option<String>,
}

pub async fn get_search(
    State(state): State<AppState>,
    ApiQuery(params): ApiQuery<SearchQuery>,
) -> Result<Json<SearchResponse>, ApiError> {
    let stored = resolve_stored(&state, params.snapshot_id.as_deref())?;
    let parsed_layers = match params
        .layers
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(csv) => {
            let mut list = Vec::new();
            for raw in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let layer = SearchLayer::from_str(raw)
                    .map_err(|e| ApiError::invalid_query(e.to_string()))?;
                list.push(layer);
            }
            Some(list)
        }
        None => None,
    };

    let res = search_snapshot(&stored.snapshot, &params.q, parsed_layers.as_deref());
    Ok(Json(res))
}

#[derive(Debug, Deserialize, Default)]
pub struct GraphQuery {
    pub snapshot_id: Option<String>,
    pub scope: Option<String>,
}

pub async fn get_graph(
    State(state): State<AppState>,
    ApiQuery(params): ApiQuery<GraphQuery>,
) -> Result<Json<WorkstationGraph>, ApiError> {
    let stored = resolve_stored(&state, params.snapshot_id.as_deref())?;
    let scope =
        parse_optional_enum::<GraphScope>(params.scope.as_deref())?.unwrap_or(GraphScope::All);
    Ok(Json(build_workstation_graph(&stored.snapshot, scope)))
}

fn resolve_stored(
    state: &AppState,
    snapshot_id: Option<&str>,
) -> Result<crate::state::StoredSnapshot, ApiError> {
    let store = state
        .store
        .read()
        .map_err(|_| ApiError::internal_error("snapshot store lock poisoned"))?;
    store.resolve(snapshot_id)
}

fn parse_optional_enum<T: FromStr<Err = anyhow::Error>>(
    raw: Option<&str>,
) -> Result<Option<T>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => T::from_str(s)
            .map(Some)
            .map_err(|e| ApiError::invalid_query(e.to_string())),
        None => Ok(None),
    }
}
