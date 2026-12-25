import { clear, el, svgEl, badge, emptyState, kvList } from "/assets/dom.js";

const SCOPES = [
  ["all", "All Relationships"],
  ["ai", "AI & MCP Topology"],
  ["apps", "Apps & Launchd"],
  ["projects", "Projects & Agents"],
  ["risks", "Risk Blast Radius"],
];

const COLUMN_BY_KIND = {
  ai_client: 0,
  launch_agent: 0,
  project: 0,
  mcp_server: 1,
  agent_skill: 1,
  hook_file: 1,
  instruction_file: 1,
  component: 2,
  pkg_receipt: 2,
  audit_finding: 3,
};

const NODE_W = 190;
const NODE_H = 52;
const COL_GAP = 260;
const ROW_GAP = 74;

function truncateLabel(text, maxLen = 24) {
  const chars = Array.from(String(text || ""));
  return chars.length > maxLen ? `${chars.slice(0, maxLen - 1).join("")}…` : chars.join("");
}

export async function renderGraph(root, ctx) {
  const snapId = ctx.state.activeSnapshotId;

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "Relationship Graph" }),
        el("p", {
          className: "page-subtitle",
          text: "Deterministic offline Tier 1 topology connecting AI clients, MCP servers, runtimes, launch agents, projects, and audit findings.",
        }),
      ]),
    ]),
  );

  const scopeTabs = el("div", { className: "tabs" });
  const searchInput = el("input", {
    type: "search",
    className: "text-input",
    placeholder: "Focus node...",
  });
  const zoomInBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm", text: "+" });
  const zoomOutBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm", text: "-" });
  const resetBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm", text: "Reset" });
  const statsLabel = el("span", { className: "muted", text: "" });
  const canvasHost = el("div");

  const legend = el("div", { className: "graph-legend" }, [
    badge("AI Client", "info"),
    badge("MCP Server", "info"),
    badge("Component", "muted"),
    badge("LaunchAgent", "muted"),
    badge("Project / Asset", "ok"),
    badge("Audit Finding", "danger"),
  ]);

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "panel-header" }, [
        scopeTabs,
        el("div", { className: "toolbar" }, [searchInput, zoomOutBtn, zoomInBtn, resetBtn, statsLabel]),
      ]),
      legend,
      canvasHost,
    ]),
  );

  let currentGraph = null;
  let selectedId = null;
  let viewBox = { x: 0, y: 0, w: 1080, h: 600 };
  let initialViewBox = { ...viewBox };
  let hasViewBox = false;
  let svgRef = null;
  let graphSeq = 0;

  function applyViewBox() {
    if (!svgRef) return;
    svgRef.setAttribute("viewBox", `${viewBox.x} ${viewBox.y} ${viewBox.w} ${viewBox.h}`);
  }

  function renderScopeTabs() {
    clear(scopeTabs);
    for (const [id, label] of SCOPES) {
      scopeTabs.appendChild(
        el("button", {
          type: "button",
          className: `tab-btn${ctx.state.graphScope === id ? " active" : ""}`,
          text: label,
          onClick: () => {
            ctx.state.graphScope = id;
            selectedId = null;
            renderScopeTabs();
            loadGraph();
          },
        }),
      );
    }
  }

  async function loadGraph() {
    const seq = ++graphSeq;
    statsLabel.textContent = "Loading...";
    try {
      const data = await ctx.api.getGraph(snapId, ctx.state.graphScope);
      if (seq !== graphSeq) return;
      currentGraph = data;
      hasViewBox = false;
      statsLabel.textContent = `${currentGraph.stats.node_count} nodes · ${currentGraph.stats.edge_count} edges · ${currentGraph.stats.finding_count} findings`;
      drawGraph(true);
    } catch (err) {
      if (seq !== graphSeq) return;
      currentGraph = null;
      hasViewBox = false;
      statsLabel.textContent = "Error";
      clear(canvasHost);
      canvasHost.appendChild(el("div", { className: "banner error", text: err.message }));
    }
  }

  function drawGraph(resetView = false) {
    clear(canvasHost);
    const graph = currentGraph;
    if (!graph || !graph.nodes || graph.nodes.length === 0) {
      canvasHost.appendChild(
        emptyState(
          "No graph nodes in this scope",
          "Try switching to 'All Relationships' or load a snapshot containing AI configs, launch agents, or findings.",
        ),
      );
      return;
    }

    const q = searchInput.value.trim().toLowerCase();
    const columns = [[], [], [], []];
    for (const node of graph.nodes) {
      const col = COLUMN_BY_KIND[node.kind] !== undefined ? COLUMN_BY_KIND[node.kind] : 2;
      columns[col].push(node);
    }

    const positions = new Map();
    let maxRows = 1;
    columns.forEach((colNodes, colIdx) => {
      if (colNodes.length > maxRows) maxRows = colNodes.length;
      colNodes.forEach((node, rowIdx) => {
        positions.set(node.id, {
          x: 40 + colIdx * COL_GAP,
          y: 40 + rowIdx * ROW_GAP,
          node,
        });
      });
    });

    const totalW = Math.max(1060, 40 + 3 * COL_GAP + NODE_W + 60);
    const totalH = Math.max(460, 40 + maxRows * ROW_GAP + 60);
    initialViewBox = { x: 0, y: 0, w: totalW, h: totalH };
    if (resetView || !hasViewBox) {
      viewBox = { ...initialViewBox };
      hasViewBox = true;
    }

    // Neighbor set for selection or search focus
    const matchedIds = new Set();
    if (selectedId) {
      matchedIds.add(selectedId);
      for (const e of graph.edges) {
        if (e.source === selectedId) matchedIds.add(e.target);
        if (e.target === selectedId) matchedIds.add(e.source);
      }
    } else if (q) {
      for (const n of graph.nodes) {
        if (n.label.toLowerCase().includes(q) || (n.subtitle || "").toLowerCase().includes(q) || n.id.toLowerCase().includes(q)) {
          matchedIds.add(n.id);
        }
      }
    }

    const hasFocus = matchedIds.size > 0;

    const svg = svgEl("svg", {
      class: "graph-svg",
      viewBox: `${viewBox.x} ${viewBox.y} ${viewBox.w} ${viewBox.h}`,
    });
    svgRef = svg;

    // Edges layer
    const edgesGroup = svgEl("g");
    for (const edge of graph.edges) {
      const from = positions.get(edge.source);
      const to = positions.get(edge.target);
      if (!from || !to) continue;
      const x1 = from.x + NODE_W;
      const y1 = from.y + NODE_H / 2;
      const x2 = to.x;
      const y2 = to.y + NODE_H / 2;
      const dx = Math.max(48, Math.abs(x2 - x1) * 0.45);
      const d = x2 >= x1
        ? `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`
        : `M ${from.x} ${y1} C ${from.x - dx} ${y1}, ${to.x + NODE_W + dx} ${y2}, ${to.x + NODE_W} ${y2}`;

      const isActive = selectedId && (edge.source === selectedId || edge.target === selectedId);
      const isDimmed = hasFocus && !isActive && !(matchedIds.has(edge.source) && matchedIds.has(edge.target));
      edgesGroup.appendChild(
        svgEl("path", {
          d,
          class: `graph-edge kind-${edge.kind}${isActive ? " active" : ""}${isDimmed ? " dimmed" : ""}`,
        }),
      );
    }
    svg.appendChild(edgesGroup);

    // Nodes layer
    const nodesGroup = svgEl("g");
    for (const { x, y, node } of positions.values()) {
      const isSelected = selectedId === node.id;
      const isDimmed = hasFocus && !matchedIds.has(node.id);
      const g = svgEl(
        "g",
        {
          class: `graph-node kind-${node.kind}${isSelected ? " selected" : ""}${isDimmed ? " dimmed" : ""}`,
          transform: `translate(${x}, ${y})`,
          onClick: (ev) => {
            ev.stopPropagation();
            selectedId = selectedId === node.id ? null : node.id;
            drawGraph();
            if (selectedId) openNodeDrawer(node, graph, ctx);
          },
        },
        [
          svgEl("rect", { class: "graph-node-rect", width: NODE_W, height: NODE_H }),
          svgEl("text", { class: "graph-node-label", x: 10, y: 22 }, [truncateLabel(node.label, 23)]),
          svgEl("text", { class: "graph-node-sub", x: 10, y: 40 }, [
            truncateLabel(node.subtitle || node.kind, 27),
          ]),
        ],
      );
      nodesGroup.appendChild(g);
    }
    svg.appendChild(nodesGroup);

    // Drag pan & wheel zoom (scoped to SVG via Pointer Capture to avoid window listener leaks)
    let dragging = false;
    let dragStart = null;
    svg.addEventListener("pointerdown", (ev) => {
      if (ev.target && ev.target.closest && ev.target.closest(".graph-node")) return;
      dragging = true;
      dragStart = { x: ev.clientX, y: ev.clientY, vx: viewBox.x, vy: viewBox.y };
      svg.classList.add("dragging");
      if (svg.setPointerCapture) svg.setPointerCapture(ev.pointerId);
    });
    svg.addEventListener("pointermove", (ev) => {
      if (!dragging || !dragStart) return;
      const rect = svg.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      const scaleX = viewBox.w / rect.width;
      const scaleY = viewBox.h / rect.height;
      viewBox.x = dragStart.vx - (ev.clientX - dragStart.x) * scaleX;
      viewBox.y = dragStart.vy - (ev.clientY - dragStart.y) * scaleY;
      applyViewBox();
    });
    const endDrag = (ev) => {
      dragging = false;
      dragStart = null;
      svg.classList.remove("dragging");
      if (svg.releasePointerCapture && ev.pointerId !== undefined) {
        try {
          svg.releasePointerCapture(ev.pointerId);
        } catch {
          // Ignore if pointer was not captured
        }
      }
    };
    svg.addEventListener("pointerup", endDrag);
    svg.addEventListener("pointercancel", endDrag);
    svg.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const factor = ev.deltaY > 0 ? 1.12 : 0.89;
      zoomBy(factor);
    }, { passive: false });

    const wrap = el("div", { className: "graph-canvas-wrap" }, [svg]);
    canvasHost.appendChild(wrap);

    if (graph.edges.length === 0) {
      canvasHost.appendChild(
        el("div", { className: "muted", text: "0 inferred edges in this scope — showing standalone nodes." }),
      );
    }
  }

  function zoomBy(factor) {
    const cx = viewBox.x + viewBox.w / 2;
    const cy = viewBox.y + viewBox.h / 2;
    const maxW = Math.max(4800, initialViewBox.w * 2.5);
    const maxH = Math.max(3600, initialViewBox.h * 2.5);
    viewBox.w = Math.max(260, Math.min(maxW, viewBox.w * factor));
    viewBox.h = Math.max(180, Math.min(maxH, viewBox.h * factor));
    viewBox.x = cx - viewBox.w / 2;
    viewBox.y = cy - viewBox.h / 2;
    applyViewBox();
  }

  zoomInBtn.addEventListener("click", () => zoomBy(0.82));
  zoomOutBtn.addEventListener("click", () => zoomBy(1.22));
  resetBtn.addEventListener("click", () => {
    viewBox = { ...initialViewBox };
    applyViewBox();
  });

  let debounce = null;
  searchInput.addEventListener("input", () => {
    if (debounce) clearTimeout(debounce);
    debounce = setTimeout(() => {
      if (!root.isConnected || !currentGraph) return;
      drawGraph();
    }, 120);
  });

  renderScopeTabs();
  await loadGraph();
}

function openNodeDrawer(node, graph, ctx) {
  const pairs = [
    ["Node ID", node.id],
    ["Kind", node.kind],
    ["Label", node.label],
  ];
  if (node.severity) pairs.push(["Severity", badge(node.severity, node.severity.toLowerCase())]);
  for (const [k, v] of Object.entries(node.metadata || {})) {
    pairs.push([k, v]);
  }

  const related = (graph.edges || []).filter((e) => e.source === node.id || e.target === node.id);
  const body = el("div", {}, [kvList(pairs)]);

  if (related.length > 0) {
    body.appendChild(el("h3", { className: "panel-title", text: `Connected Edges (${related.length})` }));
    for (const e of related) {
      const text = e.source === node.id
        ? `→ [${e.kind}] ${e.target}`
        : `← [${e.kind}] ${e.source}`;
      body.appendChild(el("div", { className: "mono muted", text }));
    }
  }

  if (!node.id.startsWith("ai_client:")) {
    body.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Open in Layer View",
        onClick: () => ctx.jumpToEntity(node.id),
      }),
    );
  }

  ctx.openDrawer(node.label, body);
}
