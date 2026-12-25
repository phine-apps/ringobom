import { clear, el } from "/assets/dom.js";

const FORMATS = [
  ["cyclonedx", "CycloneDX 1.6 JSON"],
  ["markdown", "INVENTORY.md"],
  ["json", "snapshot.json"],
];

export async function renderExport(root, ctx) {
  const snapId = ctx.state.activeSnapshotId;
  let activeFormat = "cyclonedx";
  let currentText = "";

  root.appendChild(
    el("div", { className: "page-header" }, [
      el("div", {}, [
        el("h1", { className: "page-title", text: "Export" }),
        el("p", {
          className: "page-subtitle",
          text: "Generate deterministic CycloneDX 1.6 JSON, INVENTORY.md, or snapshot.json offline.",
        }),
      ]),
    ]),
  );

  const tabBar = el("div", { className: "tabs" });
  const copyBtn = el("button", { type: "button", className: "btn btn-secondary", text: "Copy", disabled: true });
  const downloadLink = el("a", {
    className: "btn btn-primary",
    href: ctx.api.exportDownloadUrl(snapId, activeFormat),
    text: "Download",
  });
  const preview = el("pre", { className: "code-preview", text: "Loading..." });

  function renderTabs() {
    clear(tabBar);
    for (const [fmt, label] of FORMATS) {
      tabBar.appendChild(
        el("button", {
          type: "button",
          className: `tab-btn${activeFormat === fmt ? " active" : ""}`,
          text: label,
          onClick: () => {
            activeFormat = fmt;
            renderTabs();
            loadPreview();
          },
        }),
      );
    }
  }

  let previewSeq = 0;

  async function loadPreview() {
    const seq = ++previewSeq;
    currentText = "";
    copyBtn.disabled = true;
    downloadLink.setAttribute("href", ctx.api.exportDownloadUrl(snapId, activeFormat));
    preview.textContent = "Generating export...";
    try {
      const text = await ctx.api.getExportText(snapId, activeFormat);
      if (seq !== previewSeq) return;
      currentText = text;
      copyBtn.disabled = false;
      preview.textContent = currentText;
    } catch (err) {
      if (seq !== previewSeq) return;
      currentText = "";
      copyBtn.disabled = true;
      preview.textContent = `Error: ${err.message}`;
    }
  }

  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(currentText);
      ctx.showBanner("Export copied to clipboard.", "success");
    } catch {
      ctx.showBanner("Clipboard access unavailable; use Download instead.", "warn");
    }
  });

  root.appendChild(
    el("section", { className: "panel" }, [
      el("div", { className: "panel-header" }, [
        tabBar,
        el("div", { className: "toolbar" }, [copyBtn, downloadLink]),
      ]),
      preview,
    ]),
  );

  renderTabs();
  await loadPreview();
}
