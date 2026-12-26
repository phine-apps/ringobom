import { clear, el, badge, emptyState, kvList } from "/assets/dom.js";
import { componentCacheKey } from "/assets/state.js";

const KIND_OPTIONS = [
  ["", "All Kinds"],
  ["os_app", "OS App"],
  ["brew_cask", "Brew Cask"],
  ["brew_formula", "Brew Formula"],
  ["global_cli", "Global CLI"],
  ["stray_binary", "Stray Binary"],
  ["container_image", "Container Image"],
];

const SOURCE_OPTIONS = [
  ["", "All Sources"],
  ["manual", "Manual"],
  ["mac_app_store", "Mac App Store"],
  ["brew_cask", "Brew Cask"],
  ["brew_formula", "Brew Formula"],
  ["uv_tool", "uv tool"],
  ["npm_global", "npm -g"],
  ["cargo", "Cargo"],
  ["unmanaged_binary", "Unmanaged Binary"],
  ["docker", "Docker"],
  ["podman", "Podman"],
  ["unknown", "Unknown"],
];

const SORT_OPTIONS = [
  ["default", "Default Order"],
  ["name", "Name"],
  ["kind", "Kind"],
  ["source", "Source"],
  ["version", "Version (Semantic)"],
];

export async function renderComponents(root, ctx) {
  const filter = ctx.state.componentsFilter;
  const snapId = ctx.state.activeSnapshotId;

  const checkUpdatesBtn = el("button", {
    type: "button",
    className: "btn btn-primary",
    text: "Check Updates (Online)",
  });

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "Components" }),
        el("p", {
          className: "page-subtitle",
          text: "Installed apps, Homebrew packages, global CLIs, unmanaged PATH binaries, and local container images. Online update checks run only when clicked.",
        }),
      ]),
      checkUpdatesBtn,
    ]),
  );

  const kindSelect = el("select", { className: "select-input" });
  for (const [val, label] of KIND_OPTIONS) {
    kindSelect.appendChild(el("option", { value: val, selected: filter.kind === val, text: label }));
  }
  const sourceSelect = el("select", { className: "select-input" });
  for (const [val, label] of SOURCE_OPTIONS) {
    sourceSelect.appendChild(el("option", { value: val, selected: filter.source === val, text: label }));
  }
  const sortSelect = el("select", { className: "select-input" });
  for (const [val, label] of SORT_OPTIONS) {
    sortSelect.appendChild(el("option", { value: val, selected: filter.sort === val, text: label }));
  }
  const orderBtn = el("button", {
    type: "button",
    className: "btn btn-secondary",
    text: filter.order === "desc" ? "Desc ↓" : "Asc ↑",
  });
  const queryInput = el("input", {
    type: "search",
    className: "text-input",
    placeholder: "Filter name, bundle ID, or path...",
    value: filter.q || "",
  });

  const countLabel = el("span", { className: "muted", text: "" });
  const warningsBox = el("div", { className: "hidden" });
  const tableHost = el("div");

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "toolbar" }, [
        kindSelect,
        sourceSelect,
        queryInput,
        sortSelect,
        orderBtn,
        countLabel,
      ]),
      warningsBox,
      tableHost,
    ]),
  );

  let refreshSeq = 0;

  async function refreshTable() {
    const seq = ++refreshSeq;
    let data;
    try {
      data = await ctx.api.getComponents({
        snapshot_id: snapId,
        kind: filter.kind,
        source: filter.source,
        q: filter.q,
        sort: filter.sort,
        order: filter.order,
      });
    } catch (err) {
      if (seq !== refreshSeq) return;
      clear(tableHost);
      tableHost.appendChild(
        el("div", { className: "banner error", text: `Failed to load components: ${err.message}` }),
      );
      return;
    }
    if (seq !== refreshSeq) return;
    clear(tableHost);
    countLabel.textContent = `${data.total} items`;

    const cachedUpdates = ctx.state.updatesCache.get(snapId) || new Map();
    const cachedWarnings = ctx.state.updatesWarnings.get(snapId) || [];
    const showUpdateCols = cachedUpdates.size > 0;

    clear(warningsBox);
    if (cachedWarnings.length > 0) {
      warningsBox.className = "banner warn";
      const list = el("ul", { className: "warning-list" });
      for (const w of cachedWarnings) list.appendChild(el("li", { text: w }));
      warningsBox.appendChild(el("div", { text: "Update check warnings:" }));
      warningsBox.appendChild(list);
    } else {
      warningsBox.className = "hidden";
    }

    if (!data.items || data.items.length === 0) {
      tableHost.appendChild(emptyState("No matching components", "Adjust your filters or clear the search text."));
      return;
    }

    const headCols = ["Name", "Version"];
    if (showUpdateCols) {
      headCols.push("Latest", "Status");
    }
    headCols.push("Kind", "Source", "Path");

    const tbody = el("tbody");
    let highlightedRow = null;

    for (const item of data.items) {
      const upd = cachedUpdates.get(componentCacheKey(item));
      const isHighlighted = ctx.state.highlightEntityId === item.entity_id;
      const cells = [
        el("td", {}, [
          el("div", { text: item.name }),
          item.bundle_id ? el("div", { className: "mono muted", text: item.bundle_id }) : null,
        ]),
        el("td", { className: "mono", text: item.version || "-" }),
      ];
      if (showUpdateCols) {
        cells.push(el("td", { className: "mono", text: upd && upd.latest_version ? upd.latest_version : "-" }));
        cells.push(el("td", {}, [upd ? badge(upd.status.replace(/_/g, "-"), upd.status) : badge("-", "muted")]));
      }
      cells.push(
        el("td", {}, [badge(item.kind, "muted")]),
        el("td", {}, [badge(item.source, "info")]),
        el("td", { className: "mono muted", text: item.source_path || "-" }),
      );

      const tr = el(
        "tr",
        {
          className: `clickable${isHighlighted ? " highlighted" : ""}`,
          onClick: () => openComponentDrawer(item, upd, ctx),
        },
        cells,
      );
      if (isHighlighted) highlightedRow = tr;
      tbody.appendChild(tr);
    }

    tableHost.appendChild(
      el("div", { className: "table-wrap" }, [
        el("table", {}, [
          el("thead", {}, [el("tr", {}, headCols.map((h) => el("th", { text: h })))]),
          tbody,
        ]),
      ]),
    );

    if (highlightedRow) {
      highlightedRow.scrollIntoView({ block: "center" });
    }
  }

  kindSelect.addEventListener("change", () => {
    filter.kind = kindSelect.value;
    refreshTable();
  });
  sourceSelect.addEventListener("change", () => {
    filter.source = sourceSelect.value;
    refreshTable();
  });
  sortSelect.addEventListener("change", () => {
    filter.sort = sortSelect.value;
    refreshTable();
  });
  orderBtn.addEventListener("click", () => {
    filter.order = filter.order === "asc" ? "desc" : "asc";
    orderBtn.textContent = filter.order === "desc" ? "Desc ↓" : "Asc ↑";
    refreshTable();
  });

  let debounce = null;
  queryInput.addEventListener("input", () => {
    filter.q = queryInput.value;
    if (debounce) clearTimeout(debounce);
    debounce = setTimeout(() => {
      if (!root.isConnected) return;
      refreshTable();
    }, 150);
  });

  checkUpdatesBtn.addEventListener("click", async () => {
    checkUpdatesBtn.disabled = true;
    checkUpdatesBtn.textContent = "Checking updates...";
    ctx.showBanner("Running opt-in online update check...", "info", 0);
    try {
      const report = await ctx.api.checkUpdates({
        snapshot_id: snapId,
        kind: filter.kind || undefined,
        source: filter.source || undefined,
        q: filter.q || undefined,
      });
      const existing = ctx.state.updatesCache.get(snapId) || new Map();
      for (const r of report.results || []) {
        existing.set(componentCacheKey(r.component), r);
      }
      ctx.state.updatesCache.set(snapId, existing);
      ctx.state.updatesWarnings.set(snapId, report.warnings || []);
      await refreshTable();
      ctx.showBanner(`Checked updates for ${(report.results || []).length} component(s).`, "success");
    } catch (err) {
      ctx.showBanner(err.message, "error");
    } finally {
      checkUpdatesBtn.disabled = false;
      checkUpdatesBtn.textContent = "Check Updates (Online)";
    }
  });

  await refreshTable();
}

function openComponentDrawer(item, upd, ctx) {
  const pairs = [
    ["Entity ID", item.entity_id],
    ["Kind", item.kind],
    ["Source", item.source],
    ["Version", item.version || "-"],
    ["Bundle ID", item.bundle_id || "-"],
    ["Path", item.source_path || "-"],
    ["Auto-Updater", item.has_auto_updater === true ? "Detected" : item.has_auto_updater === false ? "Not detected" : "Unknown"],
  ];
  if (upd) {
    pairs.push(
      ["Latest Version", upd.latest_version || "-"],
      ["Update Status", badge(upd.status.replace(/_/g, "-"), upd.status)],
      ["Update Source", upd.source_checked || "-"],
      ["Matched ID", upd.matched_id || "-"],
    );
    if (upd.note) pairs.push(["Note", upd.note]);
  }
  const container = el("div", {}, [kvList(pairs)]);

  const metaEntries = Object.entries(item.metadata || {});
  if (metaEntries.length > 0) {
    container.appendChild(el("h3", { className: "panel-title", text: "Metadata" }));
    container.appendChild(kvList(metaEntries));
  }

  ctx.openDrawer(item.name, container);
}
