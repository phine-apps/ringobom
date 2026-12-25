// Thin HTTP API client with per-session CSRF token from <meta name="ringobom-token">.

function getCsrfToken() {
  const meta = document.querySelector('meta[name="ringobom-token"]');
  return meta ? meta.getAttribute("content") || "" : "";
}

function buildQuery(params) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

async function requestJson(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.method && options.method !== "GET" && options.method !== "HEAD") {
    headers.set("X-Ringobom-Token", getCsrfToken());
  }
  const resp = await fetch(path, { ...options, headers });
  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const msg = data && data.error && data.error.message
      ? data.error.message
      : `HTTP ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.code = data && data.error ? data.error.code : "http_error";
    throw err;
  }
  return data;
}

export const api = {
  health() {
    return requestJson("/api/health");
  },
  listSnapshots() {
    return requestJson("/api/snapshots");
  },
  getSnapshot(snapshotId) {
    return requestJson(`/api/snapshot${buildQuery({ snapshot_id: snapshotId })}`);
  },
  uploadSnapshot(rawText, label) {
    const parsed = JSON.parse(rawText);
    const body = JSON.stringify({ label, snapshot: parsed });
    return requestJson("/api/snapshots/upload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
  },
  runScan(withCve) {
    return requestJson("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ with_cve: Boolean(withCve) }),
    });
  },
  getComponents(params) {
    return requestJson(`/api/components${buildQuery(params)}`);
  },
  checkUpdates(payload) {
    return requestJson("/api/updates", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
  },
  getAudit(params) {
    return requestJson(`/api/audit${buildQuery(params)}`);
  },
  computeDiff(baseId, targetId) {
    return requestJson("/api/diff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_id: baseId, target_id: targetId }),
    });
  },
  async getExportText(snapshotId, format) {
    const url = `/api/export${buildQuery({ snapshot_id: snapshotId, format, download: false })}`;
    const resp = await fetch(url);
    const text = await resp.text();
    if (!resp.ok) {
      throw new Error(`Export failed (HTTP ${resp.status})`);
    }
    return text;
  },
  exportDownloadUrl(snapshotId, format) {
    return `/api/export${buildQuery({ snapshot_id: snapshotId, format, download: true })}`;
  },
  search(snapshotId, q, layers) {
    return requestJson(`/api/search${buildQuery({ snapshot_id: snapshotId, q, layers })}`);
  },
  getGraph(snapshotId, scope) {
    return requestJson(`/api/graph${buildQuery({ snapshot_id: snapshotId, scope })}`);
  },
};
