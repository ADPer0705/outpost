import type { APIRoute } from "astro";
import { getAllWikiPages, getNavGroups } from "../lib/wiki";

export const GET: APIRoute = async () => {
  const pages = await getAllWikiPages();
  const groups = getNavGroups(pages);
  const ordered = groups.flatMap((g) => g.items);

  const blocks: string[] = [
    "# Outpost v2.1.0 Complete Documentation",
    "URL: https://outpost.dearanayji.rocks/",
    "",
  ];

  for (const page of ordered) {
    blocks.push("================================================================================");
    blocks.push(`PAGE: ${page.title}`);
    blocks.push(`URL: https://outpost.dearanayji.rocks${page.url}`);
    blocks.push(`SOURCE: openwiki/${page.relPath}`);
    if (page.description) blocks.push(`SUMMARY: ${page.description}`);
    blocks.push("================================================================================");
    blocks.push("");
    blocks.push(page.rawBody);
    blocks.push("");
  }

  return new Response(blocks.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
