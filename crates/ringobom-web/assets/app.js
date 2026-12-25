import { api } from "/assets/api.js";
import { clear, el, badge, emptyState, formatUtc } from "/assets/dom.js";
import { appState, viewForEntityId } from "/assets/state.js";
import { renderOverview } from "/assets/views/overview.js";
import { renderComponents } from "/assets/views/components.js";
import { renderOs } from "/assets/views/os.js";
import { renderProjects } from "/assets/views/projects.js";
import { renderAi } from "/assets/views/ai.js";
import { renderAudit } from "/assets/views/audit.js";
import { renderDiff } from "/assets/views/diff.js";
import { renderExport } from "/assets/views/export.js";
import { renderGraph } from "/assets/views/graph.js";

const VIEWS = {
  overview: renderOverview,
  components: renderComponents,
  os: renderOs,
  projects: renderProjects,
  ai: renderAi,
  audit: renderAudit,
  diff: renderDiff,
  export: renderExport,
  graph: renderGraph,
};

const viewRoot = document.getElementById("view-root");
const snapshotSelect = document.getElementById("snapshot-select");
const snapshotMetaLine = document.getElementById("snapshot-meta-line");
const statusBanner = document.getElementById("status-banner");
const rescanBtn = document.getElementById("rescan-btn");
const cveCheckbox = document.getElementById("scan-cve-checkbox");
const cveToggleWrap = document.getElementById("cve-toggle-wrap");
const uploadInput = document.getElementById("upload-snapshot-input");
const drawer = document.getElementById("detail-drawer");
const drawerBackdrop = document.getElementById("drawer-backdrop");
const drawerTitle = document.getElementById("drawer-title");
const drawerBody = document.getElementById("drawer-body");
const searchModal = document.getElementById("search-modal");
const searchInput = document.getElementById("global-search-input");
const searchResults = document.getElementById("global-search-results");

let bannerTimer = null;

export function showBanner(message, type = "info", autoHideMs = 6000) {
  if (bannerTimer) {
    clearTimeout(bannerTimer);
    bannerTimer = null;
  }
  if (!message) {
    statusBanner.className = "banner hidden";
    statusBanner.textContent = "";
    return;
  }
  statusBanner.className = `banner ${type}`;
  statusBanner.textContent = message;
  if (autoHideMs > 0) {
    bannerTimer = setTimeout(() => {
      statusBanner.className = "banner hidden";
    }, autoHideMs);
  }
}

export function openDrawer(title, contentNode) {
  drawerTitle.textContent = title;
  clear(drawerBody);
  if (contentNode) drawerBody.appendChild(contentNode);
  drawer.classList.remove("hidden");
  drawerBackdrop.classList.remove("hidden");
}

export function closeDrawer() {
  drawer.classList.add("hidden");
  drawerBackdrop.classList.add("hidden");
}

export function navigateTo(view, options = {}) {
  const targetView = VIEWS[view] ? view : "overview";
  if (options.osTab) appState.osTab = options.osTab;
  if (options.aiTab) appState.aiTab = options.aiTab;
  if (options.auditFilter) {
    appState.auditFilter = { ...appState.auditFilter, ...options.auditFilter };
  }
  appState.highlightEntityId = options.entityId || null;
  appState.currentView = targetView;
  if (window.location.hash !== `#${targetView}`) {
    window.location.hash = `#${targetView}`;
  } else {
    renderCurrentView();
  }
}

export function jumpToEntity(entityId) {
  closeSearchModal();
  closeDrawer();
  const route = viewForEntityId(entityId);
  if (route.view === "components") {
    appState.componentsFilter = {
      ...appState.componentsFilter,
      kind: "",
      source: "",
      q: "",
    };
  } else if (route.view === "ai") {
    appState.aiScope = "";
  } else if (route.view === "audit") {
    appState.auditFilter = { severity: "", min_severity: "", category: "", rule_id: "" };
  }
  navigateTo(route.view, { ...route, entityId });
}

const uiCtx = {
  api,
  state: appState,
  showBanner,
  openDrawer,
  closeDrawer,
  navigateTo,
  jumpToEntity,
  reloadSnapshots,
  renderCurrentView,
};

function updateNavActive() {
  for (const link of document.querySelectorAll("#nav-list .nav-item")) {
    link.classList.toggle("active", link.dataset.view === appState.currentView);
  }
}

function renderSnapshotSelector() {
  clear(snapshotSelect);
  if (appState.snapshots.length === 0) {
    snapshotSelect.appendChild(el("option", { value: "", text: "No snapshots loaded" }));
    snapshotSelect.disabled = true;
    snapshotMetaLine.textContent = "Upload a snapshot.json or run a live scan";
    return;
  }
  snapshotSelect.disabled = false;
  for (const snap of appState.snapshots) {
    snapshotSelect.appendChild(
      el("option", {
        value: snap.id,
        selected: snap.id === appState.activeSnapshotId,
        text: `${snap.label} [${snap.id}]`,
      }),
    );
  }
  if (appState.activeMeta) {
    const m = appState.activeMeta;
    snapshotMetaLine.textContent = `${m.host.os}/${m.host.arch} · ${formatUtc(m.generated_at)} · ${m.counts.components} components · ${m.counts.findings} findings`;
  }
}

let loadSnapSeq = 0;

async function loadActiveSnapshot(snapshotId) {
  const seq = ++loadSnapSeq;
  // Invalidate any in-flight global search from the previous snapshot.
  searchSeq += 1;
  if (!snapshotId) {
    appState.activeSnapshotId = null;
    appState.activeMeta = null;
    appState.snapshot = null;
    renderSnapshotSelector();
    renderCurrentView();
    return;
  }
  let data;
  try {
    data = await api.getSnapshot(snapshotId);
  } catch (err) {
    if (seq !== loadSnapSeq) return;
    throw err;
  }
  if (seq !== loadSnapSeq) return;
  appState.activeSnapshotId = data.meta.id;
  appState.activeMeta = data.meta;
  appState.snapshot = data.snapshot;
  renderSnapshotSelector();
  await renderCurrentView();
}

export async function reloadSnapshots(selectId = null) {
  const [health, list] = await Promise.all([api.health(), api.listSnapshots()]);
  appState.health = health;
  appState.snapshots = list.snapshots || [];

  const versionEl = document.getElementById("app-version");
  if (versionEl && health.version) {
    versionEl.textContent = `v${health.version} · schema v${health.schema_version}`;
  }

  const canLiveScan = Boolean(health.capabilities && health.capabilities.live_scan);
  rescanBtn.classList.toggle("hidden", !canLiveScan);
  cveToggleWrap.classList.toggle("hidden", !canLiveScan);

  const chosen = selectId
    || (appState.snapshots.some((s) => s.id === appState.activeSnapshotId)
      ? appState.activeSnapshotId
      : list.default_snapshot_id);
  await loadActiveSnapshot(chosen);
}

let renderSeq = 0;

export async function renderCurrentView() {
  const seq = ++renderSeq;
  updateNavActive();
  clear(viewRoot);

  if (!appState.snapshot && appState.currentView !== "diff") {
    viewRoot.appendChild(
      el("div", { className: "panel" }, [
        emptyState(
          "No snapshot loaded",
          appState.health && appState.health.capabilities.live_scan
            ? "Click Rescan or upload a snapshot.json file to explore your workstation inventory."
            : "Upload a snapshot.json file using the top bar to begin.",
        ),
      ]),
    );
    return;
  }

  const renderer = VIEWS[appState.currentView] || renderOverview;
  try {
    await renderer(viewRoot, uiCtx);
  } catch (err) {
    if (seq !== renderSeq) return;
    viewRoot.appendChild(
      el("div", { className: "banner error", text: `Failed to render view: ${err.message}` }),
    );
  }
}

function openSearchModal() {
  searchModal.classList.remove("hidden");
  searchInput.focus();
  searchInput.select();
  if (!searchInput.value.trim()) {
    clear(searchResults);
    searchResults.appendChild(emptyState("Type to search across all inventory layers", "Components, LaunchAgents, .pkg receipts, extensions, projects, MCPs, skills, hooks, findings"));
  }
}

function closeSearchModal() {
  searchModal.classList.add("hidden");
}

let searchDebounce = null;
let searchSeq = 0;
async function performGlobalSearch() {
  const seq = ++searchSeq;
  const q = searchInput.value.trim();
  if (!q) {
    clear(searchResults);
    searchResults.appendChild(emptyState("Type to search across all inventory layers"));
    return;
  }
  if (!appState.activeSnapshotId) {
    clear(searchResults);
    searchResults.appendChild(emptyState("No snapshot loaded"));
    return;
  }
  try {
    const res = await api.search(appState.activeSnapshotId, q);
    if (seq !== searchSeq) return;
    clear(searchResults);
    if (res.total === 0) {
      searchResults.appendChild(emptyState(`No matches for "${q}"`));
      return;
    }
    const headerNote = res.truncated
      ? `${res.total} matches (truncated)`
      : `${res.total} matches`;
    searchResults.appendChild(el("div", { className: "muted", text: headerNote }));

    for (const [layer, hits] of Object.entries(res.groups || {})) {
      const group = el("div", {}, [
        el("div", { className: "search-group-title", text: `${layer} (${hits.length})` }),
      ]);
      for (const hit of hits) {
        group.appendChild(
          el(
            "div",
            {
              className: "search-hit",
              onClick: () => jumpToEntity(hit.entity_id),
            },
            [
              el("div", {}, [
                el("div", { text: hit.title }),
                hit.subtitle ? el("div", { className: "mono muted", text: hit.subtitle }) : null,
              ]),
              badge(hit.matched_field, "info"),
            ],
          ),
        );
      }
      searchResults.appendChild(group);
    }
  } catch (err) {
    if (seq !== searchSeq) return;
    clear(searchResults);
    searchResults.appendChild(el("div", { className: "banner error", text: err.message }));
  }
}

// Event Wiring
snapshotSelect.addEventListener("change", () => {
  loadActiveSnapshot(snapshotSelect.value).catch((err) => showBanner(err.message, "error"));
});

rescanBtn.addEventListener("click", async () => {
  rescanBtn.disabled = true;
  rescanBtn.textContent = "Scanning...";
  showBanner("Running read-only live scan...", "info", 0);
  try {
    const res = await api.runScan(cveCheckbox.checked);
    await reloadSnapshots(res.meta.id);
    const warnSuffix = res.warnings && res.warnings.length > 0
      ? ` (${res.warnings.length} warnings)`
      : "";
    showBanner(`Live scan completed: ${res.meta.label}${warnSuffix}`, "success");
  } catch (err) {
    showBanner(err.message, "error");
  } finally {
    rescanBtn.disabled = false;
    rescanBtn.textContent = "Rescan";
  }
});

uploadInput.addEventListener("change", async () => {
  const file = uploadInput.files && uploadInput.files[0];
  uploadInput.value = "";
  if (!file) return;
  try {
    const text = await file.text();
    const meta = await api.uploadSnapshot(text, file.name);
    await reloadSnapshots(meta.id);
    showBanner(`Uploaded snapshot "${meta.label}" (${meta.id})`, "success");
  } catch (err) {
    showBanner(`Upload failed: ${err.message}`, "error");
  }
});

document.getElementById("drawer-close-btn").addEventListener("click", closeDrawer);
drawerBackdrop.addEventListener("click", closeDrawer);
document.getElementById("open-search-btn").addEventListener("click", openSearchModal);
document.getElementById("close-search-btn").addEventListener("click", closeSearchModal);
searchModal.addEventListener("click", (ev) => {
  if (ev.target === searchModal) closeSearchModal();
});

searchInput.addEventListener("input", () => {
  if (searchDebounce) clearTimeout(searchDebounce);
  searchDebounce = setTimeout(performGlobalSearch, 150);
});

document.addEventListener("keydown", (ev) => {
  const activeTag = document.activeElement ? document.activeElement.tagName : "";
  const inField = activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT";
  if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
    ev.preventDefault();
    openSearchModal();
  } else if (!inField && ev.key === "/") {
    ev.preventDefault();
    openSearchModal();
  } else if (ev.key === "Escape") {
    closeSearchModal();
    closeDrawer();
  }
});

function syncViewFromHash() {
  const raw = (window.location.hash || "#overview").replace(/^#/, "");
  appState.currentView = VIEWS[raw] ? raw : "overview";
  renderCurrentView();
}

window.addEventListener("hashchange", syncViewFromHash);

// Initial boot (strictly offline: only GET /api/health, /api/snapshots, /api/snapshot)
(async function boot() {
  const initialHash = (window.location.hash || "#overview").replace(/^#/, "");
  appState.currentView = VIEWS[initialHash] ? initialHash : "overview";
  try {
    await reloadSnapshots();
  } catch (err) {
    showBanner(`Initialization failed: ${err.message}`, "error", 0);
  }
})();
