import type { APIRoute } from "astro";
import { getAllWikiPages, getNavGroups } from "../lib/wiki";

export const GET: APIRoute = async () => {
  const pages = await getAllWikiPages();
  const groups = getNavGroups(pages);

  const lines: string[] = [
    "# Outpost Wiki (v2.1.0)",
    "",
    "> Zero-trust MCP security gateway and kernel sandbox documentation.",
    "> Source repository: https://github.com/ADPer0705/outpost",
    "> Full concatenated corpus: https://outpost.dearanayji.rocks/llms-full.txt",
    "",
  ];

  for (const group of groups) {
    lines.push(`## ${group.label}`);
    lines.push("");
    for (const page of group.items) {
      lines.push(`- [${page.title}](https://outpost.dearanayji.rocks${page.url}): ${page.description}`);
    }
    lines.push("");
  }

  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
