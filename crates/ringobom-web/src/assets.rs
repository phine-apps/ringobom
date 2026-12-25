use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::error::ApiError;
use crate::state::AppState;

const TOKEN_PLACEHOLDER: &str = "__RINGOBOM_TOKEN__";

const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLES_CSS: &str = include_str!("../assets/styles.css");
const API_JS: &str = include_str!("../assets/api.js");
const STATE_JS: &str = include_str!("../assets/state.js");
const DOM_JS: &str = include_str!("../assets/dom.js");
const APP_JS: &str = include_str!("../assets/app.js");
const VIEW_OVERVIEW_JS: &str = include_str!("../assets/views/overview.js");
const VIEW_COMPONENTS_JS: &str = include_str!("../assets/views/components.js");
const VIEW_OS_JS: &str = include_str!("../assets/views/os.js");
const VIEW_PROJECTS_JS: &str = include_str!("../assets/views/projects.js");
const VIEW_AI_JS: &str = include_str!("../assets/views/ai.js");
const VIEW_AUDIT_JS: &str = include_str!("../assets/views/audit.js");
const VIEW_DIFF_JS: &str = include_str!("../assets/views/diff.js");
const VIEW_EXPORT_JS: &str = include_str!("../assets/views/export.js");
const VIEW_GRAPH_JS: &str = include_str!("../assets/views/graph.js");

/// Lists every embedded asset path and its source content for offline/CDN invariant testing.
pub fn all_embedded_assets() -> &'static [(&'static str, &'static str)] {
    &[
        ("index.html", INDEX_HTML),
        ("styles.css", STYLES_CSS),
        ("api.js", API_JS),
        ("state.js", STATE_JS),
        ("dom.js", DOM_JS),
        ("app.js", APP_JS),
        ("views/overview.js", VIEW_OVERVIEW_JS),
        ("views/components.js", VIEW_COMPONENTS_JS),
        ("views/os.js", VIEW_OS_JS),
        ("views/projects.js", VIEW_PROJECTS_JS),
        ("views/ai.js", VIEW_AI_JS),
        ("views/audit.js", VIEW_AUDIT_JS),
        ("views/diff.js", VIEW_DIFF_JS),
        ("views/export.js", VIEW_EXPORT_JS),
        ("views/graph.js", VIEW_GRAPH_JS),
    ]
}

pub async fn serve_index(State(state): State<AppState>) -> Response {
    let html = INDEX_HTML.replace(TOKEN_PLACEHOLDER, &state.csrf_token);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response()
}

pub async fn serve_asset(Path(path): Path<String>) -> Response {
    let matched: Option<(&'static str, &'static str)> = match path.as_str() {
        "styles.css" => Some(("text/css; charset=utf-8", STYLES_CSS)),
        "api.js" => Some(("text/javascript; charset=utf-8", API_JS)),
        "state.js" => Some(("text/javascript; charset=utf-8", STATE_JS)),
        "dom.js" => Some(("text/javascript; charset=utf-8", DOM_JS)),
        "app.js" => Some(("text/javascript; charset=utf-8", APP_JS)),
        "views/overview.js" => Some(("text/javascript; charset=utf-8", VIEW_OVERVIEW_JS)),
        "views/components.js" => Some(("text/javascript; charset=utf-8", VIEW_COMPONENTS_JS)),
        "views/os.js" => Some(("text/javascript; charset=utf-8", VIEW_OS_JS)),
        "views/projects.js" => Some(("text/javascript; charset=utf-8", VIEW_PROJECTS_JS)),
        "views/ai.js" => Some(("text/javascript; charset=utf-8", VIEW_AI_JS)),
        "views/audit.js" => Some(("text/javascript; charset=utf-8", VIEW_AUDIT_JS)),
        "views/diff.js" => Some(("text/javascript; charset=utf-8", VIEW_DIFF_JS)),
        "views/export.js" => Some(("text/javascript; charset=utf-8", VIEW_EXPORT_JS)),
        "views/graph.js" => Some(("text/javascript; charset=utf-8", VIEW_GRAPH_JS)),
        _ => None,
    };

    match matched {
        Some((mime, body)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, HeaderValue::from_static(mime))],
            body,
        )
            .into_response(),
        None => ApiError::not_found(format!("asset '{path}' not found")).into_response(),
    }
}
