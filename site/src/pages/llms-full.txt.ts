import type { APIRoute } from "astro";
import { getOrderedDocSequence, OUTPOST_VERSION } from "../lib/wiki";

export const GET: APIRoute = async ({ site }) => {
  const origin = (site?.toString() || "https://outpost.dearanayji.rocks").replace(/\/$/, "");
  const seq = await getOrderedDocSequence();

  const chunks: string[] = [
    `# Outpost Full Documentation (${OUTPOST_VERSION})`,
    "",
    `Source: ${origin}`,
    "",
  ];

  for (const p of seq) {
    chunks.push(
      "---",
      "",
      `# ${p.title}`,
      `URL: ${origin}${p.url}`,
      "",
      p.rawMarkdown.trim().replace(/^#\s+.+\r?\n+/, ""),
      "",
    );
  }

  return new Response(chunks.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
