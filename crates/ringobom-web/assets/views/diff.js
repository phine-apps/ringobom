import { clear, el, badge, emptyState } from "/assets/dom.js";

export async function renderDiff(root, ctx) {
  const snapshots = ctx.state.snapshots || [];

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "Snapshot Diff" }),
        el("p", {
          className: "page-subtitle",
          text: "Compare any two snapshots loaded in session memory. Upload another snapshot.json or run a Rescan to compare.",
        }),
      ]),
    ]),
  );

  if (snapshots.length < 2) {
    root.appendChild(
      el("section", { className: "panel" }, [
        emptyState(
          "At least 2 snapshots are required for Diff",
          "Use 'Upload JSON' in the top bar to load a second snapshot.json, or click 'Rescan'.",
        ),
      ]),
    );
    return;
  }

  const baseSelect = el("select", { className: "select-input" });
  const targetSelect = el("select", { className: "select-input" });
  snapshots.forEach((s, idx) => {
    baseSelect.appendChild(el("option", { value: s.id, selected: idx === 0, text: `Base: ${s.label} [${s.id}]` }));
    targetSelect.appendChild(
      el("option", { value: s.id, selected: idx === snapshots.length - 1, text: `Target: ${s.label} [${s.id}]` }),
    );
  });

  const compareBtn = el("button", { type: "button", className: "btn btn-primary", text: "Compare Snapshots" });
  const resultHost = el("div");

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "toolbar" }, [baseSelect, targetSelect, compareBtn]),
      resultHost,
    ]),
  );

  let diffSeq = 0;

  async function runCompare() {
    const seq = ++diffSeq;
    try {
      const report = await ctx.api.computeDiff(baseSelect.value, targetSelect.value);
      if (seq !== diffSeq) return;
      clear(resultHost);
      renderDiffReport(resultHost, report);
    } catch (err) {
      if (seq !== diffSeq) return;
      clear(resultHost);
      resultHost.appendChild(el("div", { className: "banner error", text: err.message }));
    }
  }

  compareBtn.addEventListener("click", runCompare);
  await runCompare();
}

function renderDiffReport(host, report) {
  const sections = [
    ["Added Components", report.added_components || [], "diff-added", (c) => `+ ${c.name} (${c.version || "-"}) [${c.source}]`],
    ["Removed Components", report.removed_components || [], "diff-removed", (c) => `- ${c.name} (${c.version || "-"}) [${c.source}]`],
    ["Updated Component Versions", report.updated_components || [], "diff-changed", (u) => `~ ${u.name}: ${u.old_version || "-"} -> ${u.new_version || "-"}`],
    ["Added MCP Servers", report.added_mcp_servers || [], "diff-added", (m) => `+ ${m.name} (${m.client} · ${m.config_path})`],
    ["Removed MCP Servers", report.removed_mcp_servers || [], "diff-removed", (m) => `- ${m.name} (${m.client} · ${m.config_path})`],
    ["Modified MCP Servers", report.modified_mcp_servers || [], "diff-changed", (m) => `~ ${m.name} (${m.client}): changed ${(m.changed_fields || []).join(", ")}`],
    ["Added Projects", report.added_projects || [], "diff-added", (p) => `+ ${p.name} (${p.ecosystem} · ${p.path})`],
    ["Removed Projects", report.removed_projects || [], "diff-removed", (p) => `- ${p.name} (${p.ecosystem} · ${p.path})`],
    ["Added Hook Files", report.added_hook_files || [], "diff-added", (h) => `+ ${h.path}`],
    ["Removed Hook Files", report.removed_hook_files || [], "diff-removed", (h) => `- ${h.path}`],
    ["Added .pkg Receipts", report.added_pkg_receipts || [], "diff-added", (p) => `+ ${p.package_id} (${p.version || "-"})`],
    ["Removed .pkg Receipts", report.removed_pkg_receipts || [], "diff-removed", (p) => `- ${p.package_id} (${p.version || "-"})`],
    ["Added Editor Extensions", report.added_editor_extensions || [], "diff-added", (e) => `+ [${e.editor}] ${e.id} (${e.version || "-"})`],
    ["Removed Editor Extensions", report.removed_editor_extensions || [], "diff-removed", (e) => `- [${e.editor}] ${e.id} (${e.version || "-"})`],
    ["Added Audit Findings", report.added_findings || [], "diff-removed", (f) => `+ [${f.severity}] ${f.rule_id} (${f.target})`],
    ["Resolved Audit Findings", report.resolved_findings || [], "diff-added", (f) => `- [${f.severity}] ${f.rule_id} (${f.target})`],
  ];

  const nonEmpty = sections.filter(([, items]) => items.length > 0);
  if (nonEmpty.length === 0) {
    host.appendChild(emptyState("No differences detected", "Both snapshots contain identical normalized entries."));
    return;
  }

  for (const [title, items, cls, fmt] of nonEmpty) {
    const list = el("div", { className: "panel" }, [
      el("div", { className: "panel-header" }, [
        el("h3", { className: "panel-title", text: title }),
        badge(String(items.length), "info"),
      ]),
    ]);
    for (const item of items) {
      list.appendChild(el("div", { className: `mono ${cls}`, text: fmt(item) }));
    }
    host.appendChild(list);
  }
}
