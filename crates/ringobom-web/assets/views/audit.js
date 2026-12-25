import { clear, el, badge, emptyState } from "/assets/dom.js";

const SEV_OPTIONS = [
  ["", "All Severities"],
  ["exact:critical", "Critical only"],
  ["exact:high", "High only"],
  ["exact:medium", "Medium only"],
  ["exact:low", "Low only"],
  ["exact:info", "Info only"],
  ["min:high", "High+"],
  ["min:medium", "Medium+"],
  ["min:low", "Low+"],
];

export function severityFilterToSelectValue(filter) {
  if (filter.severity) return `exact:${filter.severity}`;
  if (filter.min_severity) {
    if (filter.min_severity === "critical") return "exact:critical";
    if (filter.min_severity === "info") return "";
    return `min:${filter.min_severity}`;
  }
  return "";
}

export function applySeveritySelectValue(filter, val) {
  if (val && val.startsWith("exact:")) {
    filter.severity = val.slice("exact:".length);
    filter.min_severity = "";
  } else if (val && val.startsWith("min:")) {
    filter.severity = "";
    filter.min_severity = val.slice("min:".length);
  } else {
    filter.severity = "";
    filter.min_severity = "";
  }
}

export function toggleExactSeverityChip(filter, sev) {
  if (filter.severity === sev && !filter.min_severity) {
    filter.severity = "";
    filter.min_severity = "";
  } else {
    filter.severity = sev;
    filter.min_severity = "";
  }
}

export async function renderAudit(root, ctx) {
  const snap = ctx.state.snapshot;
  const snapId = ctx.state.activeSnapshotId;
  const filter = ctx.state.auditFilter;

  const categories = Array.from(new Set((snap.findings || []).map((f) => f.category))).sort();
  if (filter.category && !categories.includes(filter.category)) {
    filter.category = "";
  }

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "Audit Workbench" }),
        el("p", {
          className: "page-subtitle",
          text: "Security and hygiene findings evaluated by ringobom-core::audit and opt-in CVE scanners.",
        }),
      ]),
    ]),
  );

  const selectedVal = severityFilterToSelectValue(filter);
  const sevSelect = el("select", { className: "select-input" });
  for (const [val, label] of SEV_OPTIONS) {
    sevSelect.appendChild(el("option", { value: val, selected: selectedVal === val, text: label }));
  }

  const catSelect = el("select", { className: "select-input" }, [
    el("option", { value: "", selected: !filter.category, text: "All Categories" }),
    ...categories.map((c) => el("option", { value: c, selected: filter.category === c, text: c })),
  ]);

  const ruleInput = el("input", {
    type: "search",
    className: "text-input",
    placeholder: "Exact rule_id (e.g. ai:inline_secret)",
    value: filter.rule_id || "",
  });

  const summaryRow = el("div", { className: "severity-row" });
  const listHost = el("div");

  root.appendChild(
    el("section", { className: "panel" }, [
      summaryRow,
      el("div", { className: "toolbar" }, [sevSelect, catSelect, ruleInput]),
      listHost,
    ]),
  );

  let refreshSeq = 0;

  async function refreshAudit() {
    const seq = ++refreshSeq;
    let data;
    try {
      data = await ctx.api.getAudit({
        snapshot_id: snapId,
        severity: filter.severity,
        min_severity: filter.min_severity,
        category: filter.category,
        rule_id: filter.rule_id,
      });
    } catch (err) {
      if (seq !== refreshSeq) return;
      clear(summaryRow);
      clear(listHost);
      listHost.appendChild(
        el("div", { className: "banner error", text: `Failed to load audit findings: ${err.message}` }),
      );
      return;
    }
    if (seq !== refreshSeq) return;
    clear(summaryRow);
    clear(listHost);

    const summaryItems = [
      ["critical", data.summary.critical],
      ["high", data.summary.high],
      ["medium", data.summary.medium],
      ["low", data.summary.low],
      ["info", data.summary.info],
    ];
    for (const [sev, count] of summaryItems) {
      const isActive = filter.severity === sev && !filter.min_severity;
      summaryRow.appendChild(
        el(
          "button",
          {
            type: "button",
            className: `sev-chip${isActive ? " active" : ""}`,
            "aria-pressed": isActive ? "true" : "false",
            onClick: () => {
              toggleExactSeverityChip(filter, sev);
              sevSelect.value = severityFilterToSelectValue(filter);
              refreshAudit();
            },
          },
          [badge(sev.toUpperCase(), sev), el("span", { text: String(count) })],
        ),
      );
    }

    if (!data.findings || data.findings.length === 0) {
      const note = data.hidden_count > 0
        ? `${data.hidden_count} other findings hidden by current severity filter.`
        : "No audit findings match your filters.";
      listHost.appendChild(emptyState("No visible findings", note));
      return;
    }

    const tbody = el("tbody");
    let highlighted = null;
    for (const f of data.findings) {
      const isHl = ctx.state.highlightEntityId === f.entity_id;
      const actionCell = f.target_entity_id
        ? el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Inspect Target",
          onClick: () => ctx.jumpToEntity(f.target_entity_id),
        })
        : el("span", { className: "muted", text: "-" });

      const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
        el("td", {}, [badge(f.severity, f.severity.toLowerCase())]),
        el("td", { className: "mono", text: f.rule_id }),
        el("td", {}, [badge(f.category, "muted")]),
        el("td", { className: "mono", text: f.target }),
        el("td", {}, [
          el("div", { text: f.message }),
          f.remediation ? el("div", { className: "muted", text: `Remediation: ${f.remediation}` }) : null,
        ]),
        el("td", {}, [actionCell]),
      ]);
      if (isHl) highlighted = tr;
      tbody.appendChild(tr);
    }

    listHost.appendChild(
      el("div", { className: "table-wrap" }, [
        el("table", {}, [
          el("thead", {}, [
            el("tr", {}, ["Severity", "Rule", "Category", "Target", "Details & Remediation", "Link"].map((h) => el("th", { text: h }))),
          ]),
          tbody,
        ]),
      ]),
    );
    if (highlighted) highlighted.scrollIntoView({ block: "center" });
  }

  sevSelect.addEventListener("change", () => {
    applySeveritySelectValue(filter, sevSelect.value);
    refreshAudit();
  });
  catSelect.addEventListener("change", () => {
    filter.category = catSelect.value;
    refreshAudit();
  });
  let debounce = null;
  ruleInput.addEventListener("input", () => {
    filter.rule_id = ruleInput.value;
    if (debounce) clearTimeout(debounce);
    debounce = setTimeout(() => {
      if (!root.isConnected) return;
      refreshAudit();
    }, 200);
  });

  await refreshAudit();
}
