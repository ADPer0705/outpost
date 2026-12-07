import path from "node:path";
import { visit, SKIP } from "unist-util-visit";

const GITHUB_BLOB_BASE = "https://github.com/ADPer0705/outpost/blob/main";

function toPosix(p) {
  return p.split(path.sep).join("/");
}

/**
 * Rewrites relative links inside openwiki/ markdown files:
 * - Links staying inside openwiki/ become clean Astro routes (/slug/#hash)
 * - Links leaving openwiki/ (repo source paths) become GitHub blob URLs
 */
export function remarkOutpostLinks({ openwikiRelPath }) {
  const currentDir = path.posix.dirname(toPosix(openwikiRelPath));

  return (tree) => {
    // Strip the leading H1 if present because the page template renders the canonical H1 header.
    if (tree.children.length > 0 && tree.children[0].type === "heading" && tree.children[0].depth === 1) {
      tree.children.shift();
    }

    visit(tree, "link", (node) => {
      const url = node.url;
      if (!url || url.startsWith("#") || /^[a-z]+:/i.test(url)) {
        return;
      }

      const hashIdx = url.indexOf("#");
      const rawPath = hashIdx >= 0 ? url.slice(0, hashIdx) : url;
      const hash = hashIdx >= 0 ? url.slice(hashIdx) : "";

      // Resolve relative to `openwiki/<currentDir>`
      const joined = path.posix.normalize(path.posix.join("openwiki", currentDir, rawPath));

      if (joined.startsWith("openwiki/")) {
        const inside = joined.slice("openwiki/".length);
        if (inside === "index.md" || inside === "" || inside === ".") {
          node.url = "/" + hash;
          return;
        }
        if (inside.endsWith("/index.md")) {
          const dir = inside.slice(0, -"/index.md".length);
          node.url = `/${dir}/${hash}`;
          return;
        }
        if (inside.endsWith(".md")) {
          const slug = inside.slice(0, -".md".length);
          node.url = `/${slug}/${hash}`;
          return;
        }
        node.url = `${GITHUB_BLOB_BASE}/${joined}${hash}`;
        node.data ??= {};
        node.data.hProperties ??= {};
        node.data.hProperties.target = "_blank";
        node.data.hProperties.rel = "noopener noreferrer";
        node.data.hProperties["data-source-ref"] = "true";
        return;
      }

      // Repo-relative source path outside openwiki/
      const cleanRepoPath = joined.replace(/^(\.\.\/)+/, "");
      node.url = `${GITHUB_BLOB_BASE}/${cleanRepoPath}${hash}`;
      node.data ??= {};
      node.data.hProperties ??= {};
      node.data.hProperties.target = "_blank";
      node.data.hProperties.rel = "noopener noreferrer";
      node.data.hProperties["data-source-ref"] = "true";
    });
  };
}

/**
 * Transforms GitHub-style alerts ([!NOTE], [!TIP], [!IMPORTANT], [!WARNING], [!CAUTION])
 * and bold-prefix notes (> **Scope note:** ...) into styled callout containers.
 */
export function remarkCallouts() {
  const alertMap = {
    NOTE: { kind: "note", label: "Note" },
    TIP: { kind: "tip", label: "Tip" },
    IMPORTANT: { kind: "important", label: "Important" },
    WARNING: { kind: "warning", label: "Warning" },
    CAUTION: { kind: "warning", label: "Caution" },
  };

  return (tree) => {
    visit(tree, "blockquote", (node) => {
      const first = node.children?.[0];
      if (!first || first.type !== "paragraph" || !first.children?.length) return;

      const firstInline = first.children[0];
      if (firstInline.type === "text") {
        const m = firstInline.value.match(/^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/);
        if (m) {
          const info = alertMap[m[1]];
          firstInline.value = firstInline.value.slice(m[0].length);
          if (!firstInline.value && first.children.length > 1 && first.children[1].type === "break") {
            first.children.splice(0, 2);
          }
          node.data ??= {};
          node.data.hName = "aside";
          node.data.hProperties = { className: ["callout", `callout--${info.kind}`] };
          node.children.unshift({
            type: "paragraph",
            data: { hName: "p", hProperties: { className: ["callout-title"] } },
            children: [{ type: "text", value: info.label }],
          });
          return;
        }
      }

      if (firstInline.type === "strong" && firstInline.children?.[0]?.type === "text") {
        const labelRaw = firstInline.children[0].value.trim();
        const lower = labelRaw.toLowerCase();
        if (
          lower.startsWith("note:") ||
          lower.startsWith("scope note:") ||
          lower.startsWith("warning:") ||
          lower.startsWith("important:") ||
          lower.startsWith("tip:")
        ) {
          const kind = lower.startsWith("warning")
            ? "warning"
            : lower.startsWith("important")
              ? "important"
              : lower.startsWith("tip")
                ? "tip"
                : "note";
          node.data ??= {};
          node.data.hName = "aside";
          node.data.hProperties = { className: ["callout", `callout--${kind}`] };
        }
      }
    });
  };
}

/**
 * Converts ```mermaid fenced blocks into raw HTML containers before Shiki runs,
 * and ensures all other code blocks carry a clean language tag.
 */
export function remarkMermaidBlocks() {
  return (tree) => {
    visit(tree, "code", (node, index, parent) => {
      if (!parent || typeof index !== "number") return;
      if (node.lang === "mermaid") {
        const escaped = node.value
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;");
        parent.children[index] = {
          type: "html",
          value: `<div class="mermaid-shell"><div class="mermaid-bar"><span class="mermaid-label">Architecture diagram</span></div><pre class="mermaid">${escaped}</pre></div>`,
        };
      }
    });
  };
}

/**
 * Rehype plugin that wraps tables in a horizontal scroll wrapper, adds anchor links
 * to h2/h3 headings (recording TOC entries), and wraps Shiki <pre> code blocks
 * in a Graphite frame with language badge and Copy button.
 */
export function rehypeOutpostPolish({ headings }) {
  return (tree) => {
    visit(tree, "element", (node, index, parent) => {
      if (!parent || typeof index !== "number") return;

      // Wrap tables so wide references never cause viewport overflow
      if (node.tagName === "table" && parent.properties?.className?.[0] !== "table-wrap") {
        parent.children[index] = {
          type: "element",
          tagName: "div",
          properties: { className: ["table-wrap"] },
          children: [node],
        };
        return;
      }

      // Collect h2/h3 headings and append anchor button
      if ((node.tagName === "h2" || node.tagName === "h3") && node.properties?.id) {
        const id = String(node.properties.id);
        const text = extractText(node).trim();
        if (text) {
          headings.push({
            depth: node.tagName === "h2" ? 2 : 3,
            slug: id,
            text,
          });
        }
        node.children.push({
          type: "element",
          tagName: "a",
          properties: {
            href: `#${id}`,
            className: ["heading-anchor"],
            "aria-label": `Link to ${text}`,
          },
          children: [{ type: "text", value: "#" }],
        });
        return;
      }

      // Wrap code <pre> blocks (excluding Mermaid) in a clean code frame with copy trigger
      const rawCls = node.properties?.className ?? node.properties?.class ?? [];
      const clsList = Array.isArray(rawCls) ? rawCls : String(rawCls).split(/\s+/);
      if (
        node.tagName === "pre" &&
        !clsList.includes("mermaid") &&
        !parent.properties?.className?.includes?.("code-frame")
      ) {
        const lang = node.properties["data-language"] || "text";
        if (typeof node.properties.style === "string") {
          node.properties.style = node.properties.style.replace(/background-color:[^;]+;?/g, "");
        }
        parent.children[index] = {
          type: "element",
          tagName: "div",
          properties: { className: ["code-frame"] },
          children: [
            {
              type: "element",
              tagName: "div",
              properties: { className: ["code-bar"] },
              children: [
                {
                  type: "element",
                  tagName: "span",
                  properties: { className: ["code-lang"] },
                  children: [{ type: "text", value: String(lang) }],
                },
                {
                  type: "element",
                  tagName: "button",
                  properties: {
                    type: "button",
                    className: ["code-copy"],
                    "data-copy-code": "true",
                    "aria-label": "Copy code",
                  },
                  children: [{ type: "text", value: "Copy" }],
                },
              ],
            },
            node,
          ],
        };
        return [SKIP];
      }
    });
  };
}

function extractText(node) {
  if (!node) return "";
  if (node.type === "text") return node.value || "";
  if (Array.isArray(node.children)) {
    return node.children.map(extractText).join("");
  }
  return "";
}
