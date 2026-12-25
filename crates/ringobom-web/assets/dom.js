// Safe DOM construction helpers (strict textContent and setAttribute only).

const SVG_NS = "http://www.w3.org/2000/svg";

export function clear(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs || {})) {
    if (val === undefined || val === null || val === false) continue;
    if (key === "className") {
      node.className = String(val);
    } else if (key === "text") {
      node.textContent = String(val);
    } else if (key.startsWith("on")) {
      if (typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      }
    } else if (key === "checked" || key === "disabled" || key === "selected") {
      node[key] = Boolean(val);
    } else if (key === "value") {
      node.value = String(val);
    } else {
      node.setAttribute(key, String(val));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === undefined || child === null || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, val] of Object.entries(attrs || {})) {
    if (val === undefined || val === null || val === false) continue;
    if (key.startsWith("on")) {
      if (typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      }
    } else {
      node.setAttribute(key, String(val));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === undefined || child === null || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function badge(text, variant = "muted") {
  return el("span", { className: `badge badge-${variant}`, text });
}

export function emptyState(title, subtitle = "") {
  return el("div", { className: "empty-state" }, [
    el("div", { className: "empty-title", text: title }),
    subtitle ? el("div", { text: subtitle }) : null,
  ]);
}

export function kvList(pairs) {
  const container = el("div", { className: "kv-list" });
  for (const [k, v] of pairs) {
    container.appendChild(el("div", { className: "kv-key", text: k }));
    if (v instanceof Node) {
      container.appendChild(el("div", { className: "kv-val" }, [v]));
    } else {
      container.appendChild(el("div", { className: "kv-val mono", text: v ?? "-" }));
    }
  }
  return container;
}

export function formatUtc(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function formatUnixSeconds(ts) {
  if (ts === null || ts === undefined) return "-";
  const d = new Date(Number(ts) * 1000);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toISOString().slice(0, 10);
}
