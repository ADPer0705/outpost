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
import { createCssVariablesTheme } from "shiki";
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
  sectionHref: string;
  items: WikiPage[];
}

export interface SectionMeta {
  id: string;
  label: string;
  description: string;
  href: string;
}

export interface PortalItem {
  page: WikiPage;
  summary: string;
}

export interface PortalCategory {
  id: string;
  title: string;
  description: string;
  href: string;
  linkLabel: string;
  items: PortalItem[];
}

export interface TagCount {
  tag: string;
  count: number;
}

export const SECTION_META: Record<string, SectionMeta> = {
  architecture: {
    id: "architecture",
    label: "Architecture",
    description:
      "System topology, threat boundaries, request pipeline sequence, and daemon concurrency model.",
    href: "/architecture/",
  },
  guides: {
    id: "guides",
    label: "Guides",
    description:
      "Practical setup, installation, OpenCode integration, YAML configuration, day-2 operations, and contributor workflows.",
    href: "/guides/",
  },
  components: {
    id: "components",
    label: "Security Components",
    description:
      "Deep-dive contracts for every subsystem inside Outpost, from HTTP ingress and TOFU pinning to Bubblewrap sandboxing.",
    href: "/components/",
  },
  reference: {
    id: "reference",
    label: "Reference",
    description:
      "Authoritative CLI command tree, HTTP and Unix control APIs, JSON-RPC error codes, and security glossary.",
    href: "/reference/",
  },
};

const SHORT_SUMMARIES: Record<string, string> = {
  quickstart: "Install Outpost, initialize keys, and proxy your first MCP call in 5 minutes.",
  "guides/installation-and-releases": "Linux release installer, SHA-256 verification, tarballs, and systemd setup.",
  "guides/opencode-tutorial": "Connect OpenCode to Outpost with vault secrets, policies, and HITL approvals.",
  "architecture/overview": "How the Go daemon, Rust ONNX sidecar, and sandbox layers fit together.",
  "guides/configuration": "Field-by-field YAML reference for servers, upstreams, sandboxes, and policies.",
  "components/config-loader": "Strict schema validation, path expansion, and preflight static checks.",
  "guides/operations": "Runbooks for SIGHUP hot reloads, secret rotation, TOFU, and audit verification.",
  "guides/troubleshooting": "Diagnose startup blockers, HTTP errors, sandbox denies, and detector issues.",
  "guides/development": "Build targets, race-enabled Go tests, Rust tests, and Tier-1/Tier-2 E2E suites.",
  "architecture/security-model": "Trust boundaries, BlastRadius tiers, Lethal Trifecta IFC, and crypto guarantees.",
  "architecture/request-lifecycle": "End-to-end POST /mcp flow across forward and reverse interceptor stages.",
  "components/authorization": "Deny-by-default glob matching, first-match-wins rules, and max_tier caps.",
  "components/discovery-and-tofu": "Unicode/ANSI scrubbing, adversarial tiering, and rug-pull quarantine.",
  "components/hitl-approvals": "Yield-and-resume approval gate and replay-protected TOTP for destructive ops.",
  "components/inspection-and-dlp": "Rate limits, multi-encoding argument checks, and outbound secret redaction.",
  "components/taint-and-session-risk": "Cross-turn entity/Salami/Winnowing taint, ONNX MaxSim, and risk FSM.",
  "components/secrets-vault": "AES-256-GCM credential vault, secret:// expansion, and HKDF subkeys.",
  "components/audit-and-telemetry": "Ed25519 hash-chained JSONL audit log and W3C traceparent OTLP spans.",
  "components/control-plane": "0600 Unix domain socket API (/v1/*) powering live CLI administration.",
  "components/sandbox-and-egress": "Bubblewrap namespaces, seccomp-bpf, Landlock VFS, and UDS egress proxy.",
  "components/transport": "Stdio and Streamable HTTP drivers, anti-SSRF SafeDialer, mTLS, and OAuth 2.1.",
  "components/ingress": "Host/Origin DNS-rebinding defense, Bearer auth, and client-bound sessions.",
  "components/multiplexer": "Tool namespacing (<upstream>__<tool>), ID remapping, and server-RPC isolation.",
  "components/supervisor": "Upstream lifecycle, exponential backoff, circuit breaker, and idle reaping.",
  "architecture/runtime-model": "Goroutines, lock hierarchy, child process groups, and graceful shutdown.",
  "reference/cli": "Every outpost subcommand, global flag, offline fallback, and JSON output.",
  "reference/http-api": "POST /mcp wire format, headers, and admin.sock control endpoints.",
  "reference/errors": "Lookup table for JSON-RPC codes (-32001 to -32015) and HTTP statuses.",
  "reference/glossary": "Canonical definitions of Outpost security primitives and MCP concepts.",
};

const SECTION_ORDER: Array<{ id: string; label: string; sectionHref: string; slugs: string[] }> = [
  {
    id: "start",
    label: "Start Here",
    sectionHref: "/all-pages/",
    slugs: ["quickstart", "guides/installation-and-releases", "guides/opencode-tutorial"],
  },
  {
    id: "architecture",
    label: "Architecture",
    sectionHref: "/architecture/",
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
    sectionHref: "/guides/",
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
    sectionHref: "/components/",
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
    sectionHref: "/reference/",
    slugs: ["reference/cli", "reference/http-api", "reference/errors", "reference/glossary"],
  },
];

const PORTAL_SPEC: Array<{
  id: string;
  title: string;
  description: string;
  href: string;
  linkLabel: string;
  slugs: string[];
}> = [
  {
    id: "getting-started",
    title: "Getting Started",
    description: "Install binaries, initialize keys, and wire your first AI coding agent.",
    href: "/guides/",
    linkLabel: "All guides",
    slugs: [
      "quickstart",
      "guides/installation-and-releases",
      "guides/opencode-tutorial",
      "architecture/overview",
    ],
  },
  {
    id: "config-ops",
    title: "Configuration & Operations",
    description: "Configure outpost.yaml, hot-reload policies, and troubleshoot deployments.",
    href: "/guides/",
    linkLabel: "Guides index",
    slugs: [
      "guides/configuration",
      "components/config-loader",
      "guides/operations",
      "guides/troubleshooting",
      "guides/development",
    ],
  },
  {
    id: "security-policy",
    title: "Security Architecture & Policy",
    description: "Threat boundaries, least-privilege rules, TOFU pins, and HITL approvals.",
    href: "/architecture/",
    linkLabel: "Architecture",
    slugs: [
      "architecture/security-model",
      "architecture/request-lifecycle",
      "components/authorization",
      "components/discovery-and-tofu",
      "components/hitl-approvals",
    ],
  },
  {
    id: "inspection-audit",
    title: "Inspection, Taint & Auditing",
    description: "Argument filtering, cross-turn taint tracking, vault secrets, and audit logs.",
    href: "/components/",
    linkLabel: "Components",
    slugs: [
      "components/inspection-and-dlp",
      "components/taint-and-session-risk",
      "components/secrets-vault",
      "components/audit-and-telemetry",
      "components/control-plane",
    ],
  },
  {
    id: "sandbox-runtime",
    title: "Sandboxing, Transports & Runtime",
    description: "Linux kernel containment, upstream routing, process lifecycle, and HTTP ingress.",
    href: "/components/",
    linkLabel: "Components",
    slugs: [
      "components/sandbox-and-egress",
      "components/transport",
      "components/ingress",
      "components/multiplexer",
      "components/supervisor",
      "architecture/runtime-model",
    ],
  },
  {
    id: "reference",
    title: "Reference & Lookup",
    description: "Commands, endpoints, JSON-RPC error codes, and security definitions.",
    href: "/reference/",
    linkLabel: "Reference",
    slugs: [
      "reference/cli",
      "reference/http-api",
      "reference/errors",
      "reference/glossary",
    ],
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

    const cssVarsTheme = createCssVariablesTheme({
      name: "outpost-three-tone",
      variablePrefix: "--shiki-",
      variableDefaults: {},
      fontStyle: true,
    });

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
        theme: cssVarsTheme,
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
      groups.push({ id: spec.id, label: spec.label, sectionHref: spec.sectionHref, items });
    }
  }

  const remaining = pages.filter((p) => !used.has(p.slug));
  if (remaining.length > 0) {
    groups.push({ id: "other", label: "Additional Pages", sectionHref: "/all-pages/", items: remaining });
  }
  return groups;
}

export function getShortSummary(page: WikiPage): string {
  return SHORT_SUMMARIES[page.slug] || page.description;
}

export function getPortalCategories(pages: WikiPage[]): PortalCategory[] {
  const bySlug = new Map(pages.map((p) => [p.slug, p]));
  return PORTAL_SPEC.map((spec) => ({
    id: spec.id,
    title: spec.title,
    description: spec.description,
    href: spec.href,
    linkLabel: spec.linkLabel,
    items: spec.slugs
      .map((s) => bySlug.get(s))
      .filter((p): p is WikiPage => Boolean(p))
      .map((page) => ({
        page,
        summary: getShortSummary(page),
      })),
  })).filter((cat) => cat.items.length > 0);
}

export function getAllTags(pages: WikiPage[]): TagCount[] {
  const counts = new Map<string, number>();
  for (const page of pages) {
    for (const tag of page.tags) {
      counts.set(tag, (counts.get(tag) ?? 0) + 1);
    }
  }
  return Array.from(counts.entries())
    .map(([tag, count]) => ({ tag, count }))
    .sort((a, b) => (b.count !== a.count ? b.count - a.count : a.tag.localeCompare(b.tag)));
}

export function formatSourceHref(resource: string): { label: string; href: string } {
  const clean = resource.replace(/^repo:\/\//, "");
  return {
    label: clean,
    href: `https://github.com/ADPer0705/outpost/blob/main/${clean}`,
  };
}
