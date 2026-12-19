import type { ExportFile } from "../../gen/ExportFile";
import type { ExportFormat } from "../../gen/ExportFormat";

export function exportStem(title: string): string {
  return title.toLowerCase().replace(/[^a-z0-9]+/g, "-");
}

/** Plan and finding pages share the desktop fixture's HTML and Markdown formats. */
export function samplePage(
  page: { markdown: string; html?: string } | undefined,
  stem: string,
  format: ExportFormat,
): ExportFile | null {
  if (!page) return null;
  if (format === "html") return page.html ? { name: `${stem}.html`, contents: page.html, format } : null;
  return { name: `${stem}.md`, contents: page.markdown, format: "markdown" };
}
