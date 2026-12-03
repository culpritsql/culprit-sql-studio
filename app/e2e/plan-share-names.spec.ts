import { expect, test } from "@playwright/test";
import type * as Demo from "../src/lib/demo-api";

test("recorded plan shares download with names independent of redacted labels", async ({ page }) => {
  await page.goto("/");
  for (const [kind, name] of [["plan", "plan.md"], ["html", "compare.html"], ["markdown", "compare.md"]] as const) {
    const download = page.waitForEvent("download");
    await page.evaluate(async ({ path, kind }) => {
      const { demoApi, shareSample } = await import(path) as typeof Demo;
      const sample = (await shareSample())?.compares[0];
      if (!sample) throw new Error("A recorded comparison is required");
      const client = await demoApi();
      const options = { redact: true, notes: [] };
      const label = 'Observed SELECT "sample-marker" / café \\ notes';
      const file = kind === "plan"
        ? await client.exportPlan(sample.a, label, "markdown", options)
        : await client.exportDiff(sample.a, sample.b, label, "sample-after", kind, options);
      await client.saveFile(file.name, file.contents);
    }, { path: "/src/lib/demo-api.ts", kind });
    expect((await download).suggestedFilename()).toBe(name);
  }
});
