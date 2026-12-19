import type { APIRoute } from "astro";
import { getAllPages, getOrderedSidebar, OUTPOST_VERSION } from "../lib/wiki";

export const GET: APIRoute = async ({ site }) => {
  const origin = (site?.toString() || "https://outpost.dearanayji.rocks").replace(/\/$/, "");
  const all = await getAllPages();
  const sidebar = await getOrderedSidebar();

  const lines: string[] = [
    `# Outpost Documentation (${OUTPOST_VERSION})`,
    "",
    "> Zero-trust MCP security gateway and proxy. Pure-Go single binary with sandboxed stdio upstreams, TOFU schema pinning, DLP/taint tracking, HITL approvals with TOTP, Ed25519 hash-chained audit logs, and an embedded loopback Web UI.",
    "",
    "## Getting Started",
    "",
  ];

  const quick = all.find((p) => p.slug === "quickstart");
  if (quick) {
    lines.push(`- [${quick.title}](${origin}${quick.url}): ${quick.description}`);
  }
  lines.push("");

  for (const group of sidebar) {
    lines.push(`## ${group.meta.title}`, "");
    for (const p of group.pages) {
      lines.push(`- [${p.title}](${origin}${p.url}): ${p.description}`);
    }
    lines.push("");
  }

  lines.push(`Full single-file dump: ${origin}/llms-full.txt`, "");
  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
