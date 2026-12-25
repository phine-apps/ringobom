import { clear, el, badge, emptyState, kvList } from "/assets/dom.js";

export async function renderAi(root, ctx) {
  const snap = ctx.state.snapshot;
  const mcps = snap.mcp_servers || [];
  const skills = snap.agent_skills || [];
  const hooks = snap.hook_files || [];
  const instructions = snap.instruction_files || [];

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "AI Agents" }),
        el("p", {
          className: "page-subtitle",
          text: "Statically inspected MCP servers, skills, hooks, and instruction files. Secret values are redacted at parse time.",
        }),
      ]),
    ]),
  );

  const tabs = [
    ["mcp_servers", `MCP Servers (${mcps.length})`],
    ["agent_skills", `Skills (${skills.length})`],
    ["hook_files", `Hooks (${hooks.length})`],
    ["instruction_files", `Instructions (${instructions.length})`],
  ];

  const tabBar = el("div", { className: "tabs" });
  const scopeSelect = el("select", { className: "select-input" }, [
    el("option", { value: "", selected: ctx.state.aiScope === "", text: "All Scopes" }),
    el("option", { value: "global", selected: ctx.state.aiScope === "global", text: "Global" }),
    el("option", { value: "project", selected: ctx.state.aiScope === "project", text: "Project" }),
  ]);
  const filterInput = el("input", {
    type: "search",
    className: "text-input",
    placeholder: "Filter AI assets...",
  });
  const bodyHost = el("div");

  function renderTabs() {
    clear(tabBar);
    for (const [id, label] of tabs) {
      tabBar.appendChild(
        el("button", {
          type: "button",
          className: `tab-btn${ctx.state.aiTab === id ? " active" : ""}`,
          text: label,
          onClick: () => {
            ctx.state.aiTab = id;
            renderTabs();
            renderBody();
          },
        }),
      );
    }
  }

  function renderBody() {
    clear(bodyHost);
    const scope = ctx.state.aiScope;
    const q = filterInput.value.trim().toLowerCase();
    let highlighted = null;

    if (ctx.state.aiTab === "mcp_servers") {
      const items = mcps.filter((m) => (!scope || m.scope === scope)
        && (!q || m.name.toLowerCase().includes(q)
          || m.client.toLowerCase().includes(q)
          || (m.command || "").toLowerCase().includes(q)
          || (m.url || "").toLowerCase().includes(q)
          || m.config_path.toLowerCase().includes(q)));

      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No MCP servers match the current filters"));
        return;
      }

      const tbody = el("tbody");
      for (const m of items) {
        const entityId = `mcp:${m.scope}:${m.client}:${m.name}:${m.config_path}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const secretPills = el("div", { className: "pill-list" });
        if ((m.inline_secret_keys || []).length > 0) {
          secretPills.appendChild(badge(`inline secret (${m.inline_secret_keys.length})`, "danger"));
        }
        if ((m.env_keys || []).length > 0) {
          secretPills.appendChild(badge(`${m.env_keys.length} env keys`, "muted"));
        }
        if (m.disabled) {
          secretPills.appendChild(badge("disabled", "muted"));
        }

        const tr = el(
          "tr",
          {
            className: `clickable${isHl ? " highlighted" : ""}`,
            onClick: () => openMcpDrawer(m, entityId, ctx),
          },
          [
            el("td", { text: m.name }),
            el("td", {}, [badge(m.client, "info")]),
            el("td", {}, [badge(m.scope, "muted")]),
            el("td", { className: "mono", text: m.transport }),
            el("td", { className: "mono muted", text: m.command || m.url || "-" }),
            el("td", {}, [secretPills]),
          ],
        );
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }

      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [
              el("tr", {}, ["Server", "Client", "Scope", "Transport", "Command / URL", "Security / Env"].map((h) => el("th", { text: h }))),
            ]),
            tbody,
          ]),
        ]),
      );
    } else if (ctx.state.aiTab === "agent_skills") {
      const items = skills.filter((s) => (!scope || s.scope === scope)
        && (!q || s.name.toLowerCase().includes(q) || s.path.toLowerCase().includes(q) || (s.project || "").toLowerCase().includes(q)));
      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No agent skills"));
        return;
      }
      const tbody = el("tbody");
      for (const s of items) {
        const entityId = `skill:${s.scope}:${s.name}:${s.path}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
          el("td", { text: s.name }),
          el("td", {}, [badge(s.scope, "info")]),
          el("td", { text: s.project || "-" }),
          el("td", { className: "mono muted", text: s.path }),
        ]);
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }
      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [el("tr", {}, ["Skill", "Scope", "Project", "Path"].map((h) => el("th", { text: h })))]),
            tbody,
          ]),
        ]),
      );
    } else if (ctx.state.aiTab === "hook_files") {
      const items = hooks.filter((h) => (!scope || h.scope === scope)
        && (!q || h.path.toLowerCase().includes(q) || (h.project || "").toLowerCase().includes(q)));
      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No hook files"));
        return;
      }
      const tbody = el("tbody");
      for (const h of items) {
        const entityId = `hook:${h.scope}:${h.path}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
          el("td", {}, [badge(h.scope, "info")]),
          el("td", { text: h.project || "-" }),
          el("td", { className: "mono muted", text: h.path }),
        ]);
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }
      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [el("tr", {}, ["Scope", "Project", "Path"].map((h) => el("th", { text: h })))]),
            tbody,
          ]),
        ]),
      );
    } else {
      const items = instructions.filter((i) => (!scope || i.scope === scope)
        && (!q || i.path.toLowerCase().includes(q) || (i.project || "").toLowerCase().includes(q)));
      if (items.length === 0) {
        bodyHost.appendChild(emptyState("No instruction files"));
        return;
      }
      const tbody = el("tbody");
      for (const i of items) {
        const entityId = `instr:${i.scope}:${i.path}`;
        const isHl = ctx.state.highlightEntityId === entityId;
        const tr = el("tr", { className: isHl ? "highlighted" : "" }, [
          el("td", {}, [badge(i.scope, "info")]),
          el("td", { text: i.project || "-" }),
          el("td", { className: "mono muted", text: i.path }),
        ]);
        if (isHl) highlighted = tr;
        tbody.appendChild(tr);
      }
      bodyHost.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [el("tr", {}, ["Scope", "Project", "Path"].map((h) => el("th", { text: h })))]),
            tbody,
          ]),
        ]),
      );
    }

    if (highlighted) highlighted.scrollIntoView({ block: "center" });
  }

  scopeSelect.addEventListener("change", () => {
    ctx.state.aiScope = scopeSelect.value;
    renderBody();
  });
  filterInput.addEventListener("input", renderBody);

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "panel-header" }, [tabBar, el("div", { className: "toolbar" }, [scopeSelect, filterInput])]),
      bodyHost,
    ]),
  );

  renderTabs();
  renderBody();
}

function openMcpDrawer(m, entityId, ctx) {
  const body = el("div", {}, [
    kvList([
      ["Entity ID", entityId],
      ["Client", m.client],
      ["Scope", m.scope],
      ["Project", m.project || "-"],
      ["Config Path", m.config_path],
      ["Transport", m.transport],
      ["Command", m.command || "-"],
      ["Args", (m.args || []).join(" ") || "-"],
      ["URL", m.url || "-"],
      ["Env Keys (Redacted)", (m.env_keys || []).join(", ") || "-"],
      ["Inline Secret Keys", (m.inline_secret_keys || []).join(", ") || "None"],
      ["Disabled", m.disabled ? "Yes" : "No"],
    ]),
  ]);
  ctx.openDrawer(`MCP: ${m.name}`, body);
}
