import { clear, el, badge, emptyState, kvList } from "/assets/dom.js";

export async function renderProjects(root, ctx) {
  const snap = ctx.state.snapshot;
  const projects = snap.projects || [];

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: `Developer Projects (${projects.length})` }),
        el("p", {
          className: "page-subtitle",
          text: "Discovered repositories, ecosystems, lockfiles, and project-local AI assets.",
        }),
      ]),
    ]),
  );

  const filterInput = el("input", {
    type: "search",
    className: "text-input",
    placeholder: "Filter project name, ecosystem, lockfile, or path...",
  });
  const tableHost = el("div");

  function renderTable() {
    clear(tableHost);
    const q = filterInput.value.trim().toLowerCase();
    const filtered = projects.filter((p) => !q
      || p.name.toLowerCase().includes(q)
      || p.ecosystem.toLowerCase().includes(q)
      || p.path.toLowerCase().includes(q)
      || (p.lockfiles || []).some((l) => l.toLowerCase().includes(q)));

    if (filtered.length === 0) {
      tableHost.appendChild(emptyState("No matching projects"));
      return;
    }

    const tbody = el("tbody");
    let highlighted = null;
    for (const proj of filtered) {
      const entityId = `project:${proj.path}`;
      const isHl = ctx.state.highlightEntityId === entityId;
      const lockPills = el("div", { className: "pill-list" });
      for (const lf of proj.lockfiles || []) {
        lockPills.appendChild(badge(lf, "muted"));
      }
      const tr = el(
        "tr",
        {
          className: `clickable${isHl ? " highlighted" : ""}`,
          onClick: () => openProjectDrawer(proj, snap, ctx),
        },
        [
          el("td", { text: proj.name }),
          el("td", {}, [badge(proj.ecosystem, "info")]),
          el("td", {}, [lockPills]),
          el("td", { text: proj.dependency_count !== undefined && proj.dependency_count !== null ? String(proj.dependency_count) : "-" }),
          el("td", { className: "mono muted", text: proj.path }),
        ],
      );
      if (isHl) highlighted = tr;
      tbody.appendChild(tr);
    }

    tableHost.appendChild(
      el("div", { className: "table-wrap" }, [
        el("table", {}, [
          el("thead", {}, [
            el("tr", {}, ["Project", "Ecosystem", "Lockfiles", "Deps", "Path"].map((h) => el("th", { text: h }))),
          ]),
          tbody,
        ]),
      ]),
    );
    if (highlighted) highlighted.scrollIntoView({ block: "center" });
  }

  filterInput.addEventListener("input", renderTable);

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "toolbar" }, [filterInput]),
      tableHost,
    ]),
  );
  renderTable();
}

// Mirrors ringobom-core::graph::resolve_owner_project: longest project.path prefix match first,
// falling back to project name only when unambiguous across all projects.
export function resolveOwnerProject(projects, assetPath, projectName) {
  let best = null;
  for (const p of projects || []) {
    const prefix = String(p.path || "").replace(/\/+$/, "");
    if (!prefix) continue;
    if (assetPath === prefix || (assetPath && assetPath.startsWith(`${prefix}/`))) {
      if (!best || prefix.length > best.path.replace(/\/+$/, "").length) {
        best = p;
      }
    }
  }
  if (best) return best;

  if (projectName) {
    const byName = (projects || []).filter((p) => p.name === projectName);
    if (byName.length === 1) return byName[0];
  }
  return null;
}

export function isProjectOwnedAsset(projects, targetProject, item) {
  if (!item || item.scope !== "project") return false;
  const assetPath = item.config_path !== undefined ? item.config_path : item.path;
  const owner = resolveOwnerProject(projects, assetPath, item.project);
  return owner !== null && owner.path === targetProject.path;
}

function openProjectDrawer(proj, snap, ctx) {
  const allProjects = snap.projects || [];
  const ownedMcps = (snap.mcp_servers || []).filter((m) => isProjectOwnedAsset(allProjects, proj, m));
  const ownedSkills = (snap.agent_skills || []).filter((s) => isProjectOwnedAsset(allProjects, proj, s));
  const ownedHooks = (snap.hook_files || []).filter((h) => isProjectOwnedAsset(allProjects, proj, h));

  const box = el("div", {}, [
    kvList([
      ["Name", proj.name],
      ["Ecosystem", proj.ecosystem],
      ["Path", proj.path],
      ["Lockfiles", (proj.lockfiles || []).join(", ") || "-"],
      ["Dependencies", proj.dependency_count !== undefined && proj.dependency_count !== null ? String(proj.dependency_count) : "-"],
      ["Local MCPs", String(ownedMcps.length)],
      ["Local Skills", String(ownedSkills.length)],
      ["Local Hooks", String(ownedHooks.length)],
    ]),
  ]);

  ctx.openDrawer(proj.name, box);
}
