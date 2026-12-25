// Client-side UI state store (per browser tab, stateless on server via snapshot_id).

export const appState = {
  health: null,
  snapshots: [],
  activeSnapshotId: null,
  activeMeta: null,
  snapshot: null,
  currentView: "overview",
  highlightEntityId: null,
  // Cached opt-in update check results keyed by snapshot_id -> Map<entityKey, UpdateCheckResult>
  updatesCache: new Map(),
  updatesWarnings: new Map(),
  // Per-view persistent UI filter states
  auditFilter: { severity: "", min_severity: "", category: "", rule_id: "" },
  componentsFilter: { kind: "", source: "", q: "", sort: "default", order: "asc" },
  osTab: "launch_agents",
  aiTab: "mcp_servers",
  aiScope: "",
  graphScope: "all",
};

export function componentCacheKey(comp) {
  return `${comp.kind}:${comp.source}:${comp.name}:${comp.source_path || ""}`;
}

export function viewForEntityId(entityId) {
  if (!entityId) return { view: "overview" };
  if (entityId.startsWith("component:")) return { view: "components" };
  if (entityId.startsWith("launchd:")) return { view: "os", osTab: "launch_agents" };
  if (entityId.startsWith("pkg:")) return { view: "os", osTab: "pkg_receipts" };
  if (entityId.startsWith("ext:")) return { view: "os", osTab: "editor_extensions" };
  if (entityId.startsWith("project:")) return { view: "projects" };
  if (entityId.startsWith("mcp:")) return { view: "ai", aiTab: "mcp_servers" };
  if (entityId.startsWith("skill:")) return { view: "ai", aiTab: "agent_skills" };
  if (entityId.startsWith("hook:")) return { view: "ai", aiTab: "hook_files" };
  if (entityId.startsWith("instr:")) return { view: "ai", aiTab: "instruction_files" };
  if (entityId.startsWith("finding:")) return { view: "audit" };
  return { view: "overview" };
}
