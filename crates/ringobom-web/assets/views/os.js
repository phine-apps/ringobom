import { clear, el, badge, emptyState, formatUnixSeconds } from "/assets/dom.js";

export async function renderOs(root, ctx) {
  const snap = ctx.state.snapshot;
  const launchAgents = snap.launch_agents || [];
  const pkgReceipts = snap.pkg_receipts || [];
  const extensions = snap.editor_extensions || [];

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "OS & Blind Spots" }),
        el("p", {
          className: "page-subtitle",
          text: "LaunchAgents/Daemons, non-Apple .pkg installer receipts, and Editor / IDE extensions.",
        }),
      ]),
    ]),
  );

  const tabs = [
    ["launch_agents", `LaunchAgents & Daemons (${launchAgents.length})`],
    ["pkg_receipts", `.pkg Receipts (${pkgReceipts.length})`],
    ["editor_extensions", `Editor Extensions (${extensions.length})`],
  ];

  const tabBar = el("div", { className: "tabs" });
  const filterInput = el("input", {
    type: "search",
    className: "text-input",
    placeholder: "Filter items...",
  });
  const bodyHost = el("div");

  function renderTabs() {
    clear(tabBar);
    for (const [id, label] of tabs) {
      tabBar.appendChild(
        el("button", {
          type: "button",
          className: `tab-btn${ctx.state.osTab === id ? " active" : ""}`,
          text: label,
          onClick: () => {
            ctx.state.osTab = id;
            filterInput.value = "";
            renderTabs();
            renderActiveTab();
          },
        }),
      );
    }
  }

  function renderActiveTab() {
    clear(bodyHost);
    const q = filterInput.value.trim().toLowerCase();
    let highlighted = null;

    if (ctx.state.osTab === "launch_agents") {
      const items = launchAgents.filter((la) => !q
        || la.label.toLowerCase().includes(q)
        || (la.program || "").toLowerCase().includes(q)
        || la.plist_path.toLowerCase().includes(q));
      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No LaunchAgents or LaunchDaemons"));
        return;
      }
      const tbody = el("tbody");
      for (const la of items) {
        const entityId = `launchd:${la.scope}:${la.label}:${la.plist_path}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
          el("td", { className: "mono", text: la.label }),
          el("td", {}, [badge(la.scope, "info")]),
          el("td", {}, [badge(la.run_at_load ? "run_at_load" : "on-demand", la.run_at_load ? "warn" : "muted")]),
          el("td", {}, [badge(la.disabled ? "disabled" : "enabled", la.disabled ? "muted" : "ok")]),
          el("td", { className: "mono muted", text: la.program || "-" }),
          el("td", { className: "mono muted", text: la.plist_path }),
        ]);
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }
      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [
              el("tr", {}, ["Label", "Scope", "Trigger", "State", "Program", "Plist Path"].map((h) => el("th", { text: h }))),
            ]),
            tbody,
          ]),
        ]),
      );
    } else if (ctx.state.osTab === "pkg_receipts") {
      const items = pkgReceipts.filter((p) => !q
        || p.package_id.toLowerCase().includes(q)
        || (p.version || "").toLowerCase().includes(q));
      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No .pkg receipts"));
        return;
      }
      const tbody = el("tbody");
      for (const pkg of items) {
        const entityId = `pkg:${pkg.package_id}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
          el("td", { className: "mono", text: pkg.package_id }),
          el("td", { className: "mono", text: pkg.version || "-" }),
          el("td", { className: "mono muted", text: formatUnixSeconds(pkg.install_time) }),
        ]);
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }
      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [
              el("tr", {}, ["Package ID", "Version", "Installed"].map((h) => el("th", { text: h }))),
            ]),
            tbody,
          ]),
        ]),
      );
    } else {
      const items = extensions.filter((e) => !q
        || e.editor.toLowerCase().includes(q)
        || e.id.toLowerCase().includes(q)
        || (e.version || "").toLowerCase().includes(q)
        || e.path.toLowerCase().includes(q));
      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No editor extensions"));
        return;
      }
      const tbody = el("tbody");
      for (const ext of items) {
        const entityId = `ext:${ext.editor}:${ext.id}:${ext.path}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
          el("td", {}, [badge(ext.editor, "info")]),
          el("td", { className: "mono", text: ext.id }),
          el("td", { className: "mono", text: ext.version || "-" }),
          el("td", { className: "mono muted", text: ext.path }),
        ]);
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }
      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [
              el("tr", {}, ["Editor", "Extension ID", "Version", "Path"].map((h) => el("th", { text: h }))),
            ]),
            tbody,
          ]),
        ]),
      );
    }

    if (highlighted) highlighted.scrollIntoView({ block: "center" });
  }

  filterInput.addEventListener("input", renderActiveTab);

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "panel-header" }, [tabBar, filterInput]),
      bodyHost,
    ]),
  );

  renderTabs();
  renderActiveTab();
}
