import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";
import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkGfm from "remark-gfm";
import remarkRehype from "remark-rehype";
import rehypeRaw from "rehype-raw";
import rehypeSlug from "rehype-slug";
import rehypeStringify from "rehype-stringify";
import rehypeShiki from "@shikijs/rehype";
import {
  remarkOutpostLinks,
  remarkCallouts,
  remarkMermaidBlocks,
  rehypeOutpostPolish,
} from "./remark-outpost.mjs";

export interface WikiSource {
  id: string;
  resource: string;
}

export interface WikiHeading {
  depth: number;
  slug: string;
  text: string;
}

export interface WikiPage {
  slug: string;
  url: string;
  relPath: string;
  section: string;
  title: string;
  description: string;
  type: string;
  tags: string[];
  verifiedAt: string;
  verifiedBy: string;
  sources: WikiSource[];
  rawBody: string;
  html: string;
  headings: WikiHeading[];
  readingMinutes: number;
  wordCount: number;
  githubEditUrl: string;
}

export interface NavGroup {
  id: string;
  label: string;
  items: WikiPage[];
}

const SECTION_ORDER: Array<{ id: string; label: string; slugs: string[] }> = [
  {
    id: "start",
    label: "Start Here",
    slugs: ["quickstart", "guides/installation-and-releases", "guides/opencode-tutorial"],
  },
  {
    id: "architecture",
    label: "Architecture",
    slugs: [
      "architecture/overview",
      "architecture/security-model",
      "architecture/request-lifecycle",
      "architecture/runtime-model",
    ],
  },
  {
    id: "guides",
    label: "Guides",
    slugs: [
      "guides/configuration",
      "guides/operations",
      "guides/troubleshooting",
      "guides/development",
    ],
  },
  {
    id: "components",
    label: "Security Components",
    slugs: [
      "components/ingress",
      "components/multiplexer",
      "components/authorization",
      "components/discovery-and-tofu",
      "components/inspection-and-dlp",
      "components/taint-and-session-risk",
      "components/hitl-approvals",
      "components/sandbox-and-egress",
      "components/secrets-vault",
      "components/transport",
      "components/supervisor",
      "components/config-loader",
      "components/control-plane",
      "components/audit-and-telemetry",
    ],
  },
  {
    id: "reference",
    label: "Reference",
    slugs: ["reference/cli", "reference/http-api", "reference/errors", "reference/glossary"],
  },
];

function resolveOpenWikiDir(): string {
  const candidates = [
    path.resolve(process.cwd(), "..", "openwiki"),
    path.resolve(process.cwd(), "openwiki"),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(dir)) return dir;
  }
  throw new Error(`Could not locate openwiki directory from ${process.cwd()}`);
}

function walkMarkdownFiles(dir: string, root: string, out: string[] = []): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "misc") continue;
      walkMarkdownFiles(full, root, out);
      continue;
    }
    if (!entry.isFile() || !entry.name.endsWith(".md")) continue;
    if (entry.name === "index.md") continue;
    out.push(path.relative(root, full).split(path.sep).join("/"));
  }
  return out;
}

let cachedPagesPromise: Promise<WikiPage[]> | null = null;

export async function getAllWikiPages(): Promise<WikiPage[]> {
  if (!cachedPagesPromise) {
    cachedPagesPromise = loadAndRenderAll();
  }
  return cachedPagesPromise;
}

async function loadAndRenderAll(): Promise<WikiPage[]> {
  const openwikiDir = resolveOpenWikiDir();
  const relFiles = walkMarkdownFiles(openwikiDir, openwikiDir);

  const pages: WikiPage[] = [];
  for (const relPath of relFiles) {
    const absPath = path.join(openwikiDir, relPath);
    const raw = fs.readFileSync(absPath, "utf8");
    const parsed = matter(raw);
    const data = parsed.data as Record<string, unknown>;
    const slug = relPath.replace(/\.md$/, "");
    const section = slug.includes("/") ? slug.split("/")[0] : "start";

    const verifiedList = Array.isArray(data.verified) ? data.verified : [];
    const firstVerified = (verifiedList[0] ?? {}) as Record<string, unknown>;
    const rawVerifiedAt = firstVerified.at;
    let verifiedAt = "";
    if (rawVerifiedAt instanceof Date) {
      verifiedAt = rawVerifiedAt.toISOString().slice(0, 10);
    } else if (rawVerifiedAt) {
      const d = new Date(String(rawVerifiedAt));
      verifiedAt = Number.isNaN(d.getTime()) ? String(rawVerifiedAt).slice(0, 10) : d.toISOString().slice(0, 10);
    }
    const verifiedBy = firstVerified.by ? String(firstVerified.by) : "openwiki";

    const sourcesRaw = Array.isArray(data.sources) ? data.sources : [];
    const sources: WikiSource[] = sourcesRaw
      .map((s) => {
        const rec = s as Record<string, unknown>;
        return {
          id: String(rec.id ?? ""),
          resource: String(rec.resource ?? ""),
        };
      })
      .filter((s) => s.resource.length > 0);

    const headings: WikiHeading[] = [];
    const processor = unified()
      .use(remarkParse)
      .use(remarkGfm)
      .use(remarkOutpostLinks, { openwikiRelPath: relPath })
      .use(remarkCallouts)
      .use(remarkMermaidBlocks)
      .use(remarkRehype, { allowDangerousHtml: true })
      .use(rehypeRaw)
      .use(rehypeSlug)
      .use(rehypeShiki, {
        theme: "github-dark-default",
        addLanguageClass: true,
        transformers: [
          {
            pre(node) {
              if (this.options.lang) {
                node.properties["data-language"] = this.options.lang;
              }
            },
          },
        ],
      })
      .use(rehypeOutpostPolish, { headings })
      .use(rehypeStringify, { allowDangerousHtml: true });

    const file = await processor.process(parsed.content);
    const words = parsed.content.trim().split(/\s+/).filter(Boolean).length;
    const readingMinutes = Math.max(1, Math.round(words / 210));

    pages.push({
      slug,
      url: `/${slug}/`,
      relPath,
      section,
      title: String(data.title ?? slug),
      description: String(data.description ?? ""),
      type: String(data.type ?? "doc"),
      tags: Array.isArray(data.tags) ? data.tags.map(String) : [],
      verifiedAt,
      verifiedBy,
      sources,
      rawBody: parsed.content.trim(),
      html: String(file),
      headings,
      readingMinutes,
      wordCount: words,
      githubEditUrl: `https://github.com/ADPer0705/outpost/blob/main/openwiki/${relPath}`,
    });
  }

  // Sort deterministically according to SECTION_ORDER
  const rankMap = new Map<string, number>();
  let idx = 0;
  for (const grp of SECTION_ORDER) {
    for (const s of grp.slugs) {
      rankMap.set(s, idx++);
    }
  }

  pages.sort((a, b) => {
    const ra = rankMap.get(a.slug) ?? 9999;
    const rb = rankMap.get(b.slug) ?? 9999;
    if (ra !== rb) return ra - rb;
    return a.slug.localeCompare(b.slug);
  });

  return pages;
}

export function getNavGroups(pages: WikiPage[]): NavGroup[] {
  const bySlug = new Map(pages.map((p) => [p.slug, p]));
  const used = new Set<string>();
  const groups: NavGroup[] = [];

  for (const spec of SECTION_ORDER) {
    const items: WikiPage[] = [];
    for (const s of spec.slugs) {
      const p = bySlug.get(s);
      if (p) {
        items.push(p);
        used.add(s);
      }
    }
    if (items.length > 0) {
      groups.push({ id: spec.id, label: spec.label, items });
    }
  }

  const remaining = pages.filter((p) => !used.has(p.slug));
  if (remaining.length > 0) {
    groups.push({ id: "other", label: "Additional Pages", items: remaining });
  }
  return groups;
}

export function formatSourceHref(resource: string): { label: string; href: string } {
  const clean = resource.replace(/^repo:\/\//, "");
  return {
    label: clean,
    href: `https://github.com/ADPer0705/outpost/blob/main/${clean}`,
  };
}
