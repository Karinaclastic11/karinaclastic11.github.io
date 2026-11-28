// HTML & Rich Text → Markdown (client-side). Depends on globals TurndownService + turndownPluginGfm.
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const rich = $("rich"), input = $("in"), out = $("out"), stats = $("stats");

  function makeService() {
    const td = new TurndownService({
      headingStyle: $("opt-heading").value,
      bulletListMarker: $("opt-bullet").value,
      codeBlockStyle: "fenced",
      emDelimiter: "_",
      hr: "---",
    });
    if ($("opt-gfm").checked && window.turndownPluginGfm) td.use(window.turndownPluginGfm.gfm);
    td.remove(["script", "style", "noscript", "iframe", "meta", "link"]);
    // Google Docs wraps everything in <b style="font-weight:normal">; unwrap it.
    td.addRule("gdocsWrapper", {
      filter: (n) => n.nodeName === "B" && /font-weight:\s*normal/i.test(n.getAttribute("style") || ""),
      replacement: (c) => c,
    });
    return td;
  }

  function convert(html) {
    // DOMParser never executes scripts; the parsed tree is only read, never inserted.
    const doc = new DOMParser().parseFromString(html, "text/html");
    return makeService().turndown(doc.body).trim();
  }

  function render() {
    const html = input.value;
    if (!html.trim()) { out.value = ""; stats.textContent = ""; return; }
    try {
      out.value = convert(html);
      const words = out.value.split(/\s+/).filter(Boolean).length;
      stats.textContent = `${out.value.length.toLocaleString()} chars · ${words.toLocaleString()} words`;
    } catch (e) {
      out.value = "";
      stats.textContent = `Error: ${e.message}`;
    }
  }

  rich.addEventListener("paste", (e) => {
    const cd = e.clipboardData;
    if (!cd) return;
    e.preventDefault();
    const html = cd.getData("text/html");
    const text = cd.getData("text/plain");
    input.value = html || text.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c])).replace(/\n/g, "<br>");
    rich.textContent = `✓ Pasted ${html ? "rich text" : "plain text"} (${(html || text).length.toLocaleString()} chars). HTML shown below.`;
    render();
  });
  input.addEventListener("input", render);
  ["opt-gfm", "opt-bullet", "opt-heading"].forEach((id) => $(id).addEventListener("change", render));

  $("copy").addEventListener("click", async () => {
    if (!out.value) return;
    try { await navigator.clipboard.writeText(out.value); stats.textContent = "Copied ✓"; }
    catch { out.select(); document.execCommand("copy"); stats.textContent = "Copied ✓"; }
  });
  $("download").addEventListener("click", () => {
    if (!out.value) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([out.value + "\n"], { type: "text/markdown;charset=utf-8" }));
    a.download = "converted.md";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });
  $("clear").addEventListener("click", () => { input.value = ""; rich.textContent = ""; render(); });

  window.LLConvert = convert; // exposed for automated tests
})();
