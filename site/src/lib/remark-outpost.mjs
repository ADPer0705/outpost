import path from "node:path";
import { visit } from "unist-util-visit";

const ALERT_META = {
  NOTE: { label: "Note", cls: "note" },
  TIP: { label: "Tip", cls: "tip" },
  IMPORTANT: { label: "Important", cls: "important" },
  WARNING: { label: "Warning", cls: "warning" },
  CAUTION: { label: "Caution", cls: "caution" },
};

const ALERT_ICONS = {
  note: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>',
  tip: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6"/><path d="M10 22h4"/></svg>',
  important: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 9v4"/><path d="M12 17h.01"/><path d="M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"/></svg>',
  warning: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
  caution: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>',
};

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function rewriteWikiHref(rawUrl, currentRelPath) {
  if (!rawUrl || /^(https?:|mailto:|tel:|#)/i.test(rawUrl)) return rawUrl;
  const hashIdx = rawUrl.indexOf("#");
  const hash = hashIdx >= 0 ? rawUrl.slice(hashIdx) : "";
  const bare = hashIdx >= 0 ? rawUrl.slice(0, hashIdx) : rawUrl;
  if (!bare) return rawUrl;

  const baseDir = path.posix.dirname(currentRelPath);
  let resolved = path.posix.normalize(path.posix.join(baseDir, bare));
  if (resolved.startsWith("..")) return rawUrl;

  resolved = resolved.replace(/^\.\//, "").replace(/^\/+/, "");
  if (resolved === "index.md" || resolved === "" || resolved === ".") {
    return "/" + hash;
  }
  if (resolved.endsWith("/index.md")) {
    return "/" + resolved.slice(0, -"/index.md".length) + "/" + hash;
  }
  if (resolved.endsWith(".md")) {
    return "/" + resolved.slice(0, -3) + "/" + hash;
  }
  if (!path.posix.extname(resolved)) {
    return "/" + resolved.replace(/\/$/, "") + "/" + hash;
  }
  return rawUrl;
}

export function remarkOutpostLinks(currentRelPath) {
  return () => (tree) => {
    visit(tree, "link", (node) => {
      if (node.url) {
        node.url = rewriteWikiHref(node.url, currentRelPath);
      }
    });
  };
}

export function remarkOutpostAlerts() {
  return () => (tree) => {
    visit(tree, "blockquote", (node, index, parent) => {
      if (!parent || typeof index !== "number" || !node.children?.length) return;
      const first = node.children[0];
      if (first.type !== "paragraph" || !first.children?.length) return;
      const lead = first.children[0];
      if (lead.type !== "text") return;

      const match = lead.value.match(/^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*\n?/i);
      if (!match) return;

      const key = match[1].toUpperCase();
      const meta = ALERT_META[key];
      if (!meta) return;

      const remainder = lead.value.slice(match[0].length);
      if (remainder.length > 0) {
        lead.value = remainder;
      } else {
        first.children.shift();
        if (first.children[0]?.type === "break") {
          first.children.shift();
        }
      }
      if (first.children.length === 0) {
        node.children.shift();
      }

      const headerNode = {
        type: "html",
        value: `<div class="callout__head">${ALERT_ICONS[meta.cls]}<span>${meta.label}</span></div>`,
      };

      node.data = {
        ...(node.data || {}),
        hName: "aside",
        hProperties: {
          className: ["callout", `callout--${meta.cls}`],
          role: "note",
        },
      };
      node.children = [headerNode, ...node.children];
    });
  };
}

export function remarkOutpostMermaid() {
  return () => (tree) => {
    visit(tree, "code", (node, index, parent) => {
      if (!parent || typeof index !== "number") return;
      if (String(node.lang || "").toLowerCase() !== "mermaid") return;
      const src = escapeHtml(node.value || "");
      parent.children[index] = {
        type: "html",
        value:
          `<figure class="mermaid-figure" data-mermaid-source="${src}">` +
          `<div class="mermaid-frame"><pre class="mermaid">${src}</pre></div>` +
          `<figcaption class="mermaid-bar">` +
          `<span class="mermaid-bar__label">Diagram</span>` +
          `<button type="button" class="mermaid-zoom-btn" data-mermaid-zoom aria-label="Expand diagram">` +
          `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></svg>` +
          `<span>Expand</span></button></figcaption></figure>`,
      };
    });
  };
}

export function rehypeOutpostPolish() {
  return () => (tree) => {
    // Wrap tables for clean mobile scrolling
    visit(tree, "element", (node, index, parent) => {
      if (!parent || typeof index !== "number") return;
      if (node.tagName === "table") {
        parent.children[index] = {
          type: "element",
          tagName: "div",
          properties: { className: ["table-scroll"] },
          children: [node],
        };
      }
    });

    // Enhance code blocks with frame + copy button (skip mermaid)
    visit(tree, "element", (node, index, parent) => {
      if (!parent || typeof index !== "number") return;
      if (node.tagName !== "pre") return;
      const classes = node.properties?.className;
      const clsArr = Array.isArray(classes) ? classes : typeof classes === "string" ? [classes] : [];
      if (clsArr.includes("mermaid")) return;

      const codeEl = node.children?.find((c) => c.type === "element" && c.tagName === "code");
      let lang = "";
      if (codeEl?.properties?.className) {
        const cList = Array.isArray(codeEl.properties.className)
          ? codeEl.properties.className
          : [String(codeEl.properties.className)];
        const langClass = cList.find((c) => String(c).startsWith("language-"));
        if (langClass) lang = String(langClass).replace("language-", "");
      }
      if (!lang && node.properties?.dataLanguage) {
        lang = String(node.properties.dataLanguage);
      }
      const displayLang = lang === "bash" ? "sh" : lang || "text";

      parent.children[index] = {
        type: "element",
        tagName: "div",
        properties: { className: ["code-frame"] },
        children: [
          {
            type: "element",
            tagName: "div",
            properties: { className: ["code-frame__bar"] },
            children: [
              {
                type: "element",
                tagName: "span",
                properties: { className: ["code-frame__lang"] },
                children: [{ type: "text", value: displayLang }],
              },
              {
                type: "element",
                tagName: "button",
                properties: {
                  type: "button",
                  className: ["code-copy-btn"],
                  dataCopyCode: "",
                  ariaLabel: "Copy code",
                },
                children: [
                  {
                    type: "element",
                    tagName: "span",
                    properties: { className: ["code-copy-btn__label"] },
                    children: [{ type: "text", value: "Copy" }],
                  },
                ],
              },
            ],
          },
          node,
        ],
      };
    });

    // Add hover anchor link to h2/h3 headings with ids
    visit(tree, "element", (node) => {
      if ((node.tagName === "h2" || node.tagName === "h3") && node.properties?.id) {
        const id = String(node.properties.id);
        node.children.push({
          type: "element",
          tagName: "a",
          properties: {
            href: `#${id}`,
            className: ["heading-anchor"],
            ariaLabel: `Link to section ${id}`,
          },
          children: [{ type: "text", value: "#" }],
        });
      }
    });
  };
}
