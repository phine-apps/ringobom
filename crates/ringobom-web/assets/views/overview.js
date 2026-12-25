import { el, badge, emptyState, formatUtc } from "/assets/dom.js";

export async function renderOverview(root, ctx) {
  const snap = ctx.state.snapshot;
  const meta = ctx.state.activeMeta;

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "Overview" }),
        el("p", {
          className: "page-subtitle",
          text: `${meta.label} · ${snap.host.os}/${snap.host.arch} · Generated ${formatUtc(snap.generated_at)}`,
        }),
      ]),
    ]),
  );

  const aiTotal = (snap.mcp_servers || []).length
    + (snap.agent_skills || []).length
    + (snap.hook_files || []).length
    + (snap.instruction_files || []).length;

  const kpis = [
    ["Components", (snap.components || []).length, "components", {}],
    ["LaunchAgents", (snap.launch_agents || []).length, "os", { osTab: "launch_agents" }],
    [".pkg Receipts", (snap.pkg_receipts || []).length, "os", { osTab: "pkg_receipts" }],
    ["Editor Extensions", (snap.editor_extensions || []).length, "os", { osTab: "editor_extensions" }],
    ["Projects", (snap.projects || []).length, "projects", {}],
    ["AI Assets", aiTotal, "ai", {}],
    ["Audit Findings", (snap.findings || []).length, "audit", {}],
  ];

  const kpiGrid = el("div", { className: "kpi-grid" });
  for (const [label, count, view, opts] of kpis) {
    kpiGrid.appendChild(
      el(
        "div",
        {
          className: "kpi-card",
          onClick: () => ctx.navigateTo(view, opts),
        },
        [
          el("div", { className: "kpi-label", text: label }),
          el("div", { className: "kpi-value", text: String(count) }),
        ],
      ),
    );
  }
  root.appendChild(kpiGrid);

  // Audit severity breakdown
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of snap.findings || []) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }

  const sevRow = el("div", { className: "severity-row" });
  for (const sev of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
    sevRow.appendChild(
      el(
        "button",
        {
          type: "button",
          className: "sev-chip",
          onClick: () => ctx.navigateTo("audit", { auditFilter: { severity: sev.toLowerCase(), min_severity: "", category: "", rule_id: "" } }),
        },
        [
          badge(sev, sev.toLowerCase()),
          el("span", { text: String(counts[sev]) }),
        ],
      ),
    );
  }

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "panel-header" }, [
        el("h2", { className: "panel-title", text: "Audit Severity Summary" }),
        el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Open Audit Workbench",
          onClick: () => ctx.navigateTo("audit"),
        }),
      ]),
      sevRow,
    ]),
  );

  // Scan Coverage table
  const coverage = snap.coverage || [];
  const coveragePanel = el("section", { className: "panel" }, [
    el("h2", { className: "panel-title", text: "Scan Coverage" }),
  ]);

  if (coverage.length === 0) {
    coveragePanel.appendChild(emptyState("No scan coverage entries", "This snapshot may have been created by an older v0.1 schema."));
  } else {
    const tbody = el("tbody");
    for (const cov of coverage) {
      const statusVariant = cov.status === "ok" ? "ok" : cov.status === "warning" ? "warn" : "danger";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { className: "mono", text: cov.collector }),
          el("td", {}, [badge(cov.status, statusVariant)]),
          el("td", { text: String(cov.item_count) }),
          el("td", { className: "mono muted", text: cov.detail || "-" }),
        ]),
      );
    }
    coveragePanel.appendChild(
      el("div", { className: "table-wrap" }, [
        el("table", {}, [
          el("thead", {}, [
            el("tr", {}, [
              el("th", { text: "Collector" }),
              el("th", { text: "Status" }),
              el("th", { text: "Items" }),
              el("th", { text: "Detail" }),
            ]),
          ]),
          tbody,
        ]),
      ]),
    );
  }
  root.appendChild(coveragePanel);

  // Warnings
  const warnings = snap.warnings || [];
  const warnPanel = el("section", { className: "panel" }, [
    el("h2", { className: "panel-title", text: `Scan Warnings (${warnings.length})` }),
  ]);
  if (warnings.length === 0) {
    warnPanel.appendChild(el("div", { className: "muted", text: "No warnings recorded." }));
  } else {
    const list = el("ul", { className: "warning-list" });
    for (const w of warnings) {
      list.appendChild(el("li", { text: w }));
    }
    warnPanel.appendChild(list);
  }
  root.appendChild(warnPanel);
}
