import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";
import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkGfm from "remark-gfm";
import remarkRehype from "remark-rehype";
import rehypeRaw from "rehype-raw";
import rehypeSlug from "rehype-slug";
import rehypeShiki from "@shikijs/rehype";
import rehypeStringify from "rehype-stringify";
import { visit } from "unist-util-visit";
import {
  remarkOutpostAlerts,
  remarkOutpostLinks,
  remarkOutpostMermaid,
  rehypeOutpostPolish,
} from "./remark-outpost.mjs";

export const WIKI_ROOT = path.resolve(process.cwd(), "../openwiki");
export const REPO_URL = "https://github.com/ADPer0705/outpost";
export const OUTPOST_VERSION = "v2.2.0";

export interface TocHeading {
  depth: 2 | 3;
  slug: string;
  text: string;
}

export interface WikiPage {
  relPath: string;
  slug: string; // e.g. "quickstart", "guides/web-ui", "" for home
  url: string; // e.g. "/quickstart/", "/guides/web-ui/"
  section: string; // "" for root pages, else "concepts"|"architecture"|...
  isSectionIndex: boolean;
  title: string;
  description: string;
  type: string;
  tags: string[];
  verifiedAt: string;
  readingTimeMin: number;
  rawMarkdown: string;
  headings: TocHeading[];
  html: string;
}

export interface SectionMeta {
  id: string;
  title: string;
  shortTitle: string;
  description: string;
  order: string[];
}

export const SECTIONS: SectionMeta[] = [
  {
    id: "concepts",
    title: "Concepts",
    shortTitle: "Concepts",
    description: "Threat model, trust boundaries, fail-closed principles, and the information-flow lattice.",
    order: ["security-model"],
  },
  {
    id: "architecture",
    title: "Architecture",
    shortTitle: "Architecture",
    description: "Three planes, the onion security pipeline, discovery guard, and configuration/state boundaries.",
    order: ["overview", "request-lifecycle", "configuration-and-state"],
  },
  {
    id: "guides",
    title: "Guides",
    shortTitle: "Guides",
    description: "Practical walkthroughs for installing, configuring upstreams, policies, secrets, Web UI, and operations.",
    order: [
      "installation",
      "add-an-upstream",
      "clients-and-policies",
      "secrets-and-credentials",
      "connect-an-agent",
      "web-ui",
      "operations-and-reloads",
      "troubleshooting",
      "incident-response",
      "development",
    ],
  },
  {
    id: "security",
    title: "Security",
    shortTitle: "Security",
    description: "Deep dives into IAM, TOFU pinning, DLP/taint/session risk, Linux sandboxing, OAuth brokering, and audit.",
    order: [
      "identity-and-access",
      "tool-trust-and-input-inspection",
      "dlp-taint-and-session-risk",
      "sandbox-network-and-runtime-limits",
      "secrets-and-credential-brokering",
      "human-oversight-audit-and-preflight",
    ],
  },
  {
    id: "reference",
    title: "Reference",
    shortTitle: "Reference",
    description: "Exact contracts for CLI flags, YAML config keys, MCP HTTP, control socket, Web UI API, and error codes.",
    order: [
      "cli",
      "configuration",
      "http-api",
      "control-plane-api",
      "web-ui-api",
      "errors-and-limits",
      "package-map",
      "glossary",
    ],
  },
];

const SECTION_MAP = new Map(SECTIONS.map((s) => [s.id, s]));

function collectMarkdownFiles(dir: string, base = dir): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectMarkdownFiles(full, base));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(path.relative(base, full).split(path.sep).join("/"));
    }
  }
  return out.sort();
}

function extractNodeText(node: unknown): string {
  if (!node || typeof node !== "object") return "";
  const n = node as { type?: string; value?: string; children?: unknown[] };
  if (n.type === "text" || n.type === "inlineCode") return n.value || "";
  if (Array.isArray(n.children)) return n.children.map(extractNodeText).join("");
  return "";
}

function extractTitle(markdown: string, fallback: string): string {
  const m = markdown.match(/^#\s+(.+)$/m);
  return m ? m[1].trim() : fallback;
}

function stripLeadingH1(markdown: string): string {
  return markdown.replace(/^\s*#\s+.+\r?\n+/, "");
}

function estimateReadingTime(markdown: string): number {
  const words = markdown
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/`[^`]*`/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean).length;
  return Math.max(1, Math.round(words / 220));
}

function extractDescription(markdown: string, fmDesc?: string): string {
  if (fmDesc && fmDesc.trim()) return fmDesc.trim();
  const lines = stripLeadingH1(markdown)
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !l.startsWith(">") && !l.startsWith("```") && !l.startsWith("|"));
  return (lines[0] || "Outpost zero-trust MCP security gateway documentation.").replace(/\[([^\]]+)\]\([^)]+\)/g, "$1");
}

function buildProcessor(relPath: string, headings: TocHeading[]) {
  return unified()
    .use(remarkParse)
    .use(remarkGfm)
    .use(remarkOutpostLinks(relPath))
    .use(remarkOutpostAlerts())
    .use(remarkOutpostMermaid())
    .use(remarkRehype, { allowDangerousHtml: true })
    .use(rehypeRaw)
    .use(rehypeSlug)
    .use(() => (tree) => {
      visit(tree, "element", (node: { tagName?: string; properties?: Record<string, unknown>; children?: unknown[] }) => {
        if ((node.tagName === "h2" || node.tagName === "h3") && node.properties?.id) {
          const text = extractNodeText(node).trim();
          if (text) {
            headings.push({
              depth: node.tagName === "h2" ? 2 : 3,
              slug: String(node.properties.id),
              text,
            });
          }
        }
      });
    })
    .use(rehypeShiki, {
      themes: {
        light: "github-light",
        dark: "github-dark-dimmed",
      },
      defaultColor: false,
    })
    .use(rehypeOutpostPolish())
    .use(rehypeStringify, { allowDangerousHtml: true });
}

let cachedPages: WikiPage[] | null = null;

export async function getAllPages(): Promise<WikiPage[]> {
  if (cachedPages) return cachedPages;

  const files = collectMarkdownFiles(WIKI_ROOT);
  const pages: WikiPage[] = [];

  for (const relPath of files) {
    const rawFile = fs.readFileSync(path.join(WIKI_ROOT, relPath), "utf8");
    const parsed = matter(rawFile);
    const data = parsed.data as Record<string, unknown>;
    const bodyRaw = parsed.content;

    const isRootIndex = relPath === "index.md";
    const isSectionIndex = !isRootIndex && relPath.endsWith("/index.md");
    const parts = relPath.split("/");
    const section = parts.length > 1 ? parts[0] : "";

    let slug = relPath.replace(/\.md$/, "");
    if (isRootIndex) slug = "";
    else if (isSectionIndex) slug = section;

    const url = slug ? `/${slug}/` : "/";
    const fallbackTitle = isSectionIndex
      ? SECTION_MAP.get(section)?.title || section
      : path.basename(relPath, ".md").replace(/-/g, " ");

    const title = (typeof data.title === "string" && data.title.trim()) || extractTitle(bodyRaw, fallbackTitle);
    const description = extractDescription(
      bodyRaw,
      typeof data.description === "string" ? data.description : undefined,
    );
    const type = typeof data.type === "string" ? data.type : isSectionIndex ? "index" : "guide";
    const tags = Array.isArray(data.tags) ? data.tags.map(String) : [];

    let verifiedAt = "";
    if (Array.isArray(data.verified) && data.verified[0] && typeof data.verified[0].at === "string") {
      verifiedAt = data.verified[0].at.slice(0, 10);
    } else if (data.generated && typeof (data.generated as { at?: string }).at === "string") {
      verifiedAt = String((data.generated as { at: string }).at).slice(0, 10);
    }

    const contentForRender = stripLeadingH1(bodyRaw);
    const headings: TocHeading[] = [];
    const html = String(await buildProcessor(relPath, headings).process(contentForRender));

    pages.push({
      relPath,
      slug,
      url,
      section,
      isSectionIndex,
      title,
      description,
      type,
      tags,
      verifiedAt,
      readingTimeMin: estimateReadingTime(bodyRaw),
      rawMarkdown: bodyRaw,
      headings,
      html,
    });
  }

  cachedPages = pages;
  return pages;
}

export async function getOrderedSidebar(): Promise<
  Array<{ meta: SectionMeta; pages: WikiPage[] }>
> {
  const all = await getAllPages();
  return SECTIONS.map((meta) => {
    const sectionPages = all.filter((p) => p.section === meta.id && !p.isSectionIndex);
    sectionPages.sort((a, b) => {
      const aName = path.basename(a.relPath, ".md");
      const bName = path.basename(b.relPath, ".md");
      const ai = meta.order.indexOf(aName);
      const bi = meta.order.indexOf(bName);
      if (ai >= 0 && bi >= 0) return ai - bi;
      if (ai >= 0) return -1;
      if (bi >= 0) return 1;
      return a.title.localeCompare(b.title);
    });
    return { meta, pages: sectionPages };
  });
}

export async function getOrderedDocSequence(): Promise<WikiPage[]> {
  const all = await getAllPages();
  const seq: WikiPage[] = [];
  const quickstart = all.find((p) => p.slug === "quickstart");
  if (quickstart) seq.push(quickstart);
  const sidebar = await getOrderedSidebar();
  for (const group of sidebar) {
    seq.push(...group.pages);
  }
  return seq;
}

export async function getSectionMeta(sectionId: string): Promise<SectionMeta | undefined> {
  return SECTION_MAP.get(sectionId);
}
