import { expect, type Locator } from "@playwright/test";

/**
 * Open a folded evidence panel by its header row, unless it is open already. `panel` is the panel's region (its
 * title names it) or anything holding it; the first fold inside is the one opened.
 */
export async function openEvidence(panel: Locator) {
  const fold = panel.locator("details.evidence").first();
  if (await fold.getAttribute("open") === null) await fold.locator(":scope > summary").click();
  await expect(fold).toHaveAttribute("open", "");
}

/**
 * Where a recorded time keeps its exact value: native text shows it as recorded; a readable time keeps it on hover
 * (a title) or as a time element's machine value.
 */
export function exactTime(scope: Locator, recorded: string): Locator {
  return scope.getByText(recorded, { exact: false })
    .or(scope.locator(`[title*="${recorded}"], time[datetime="${recorded}"]`))
    .first();
}

/** Open a panel's "About this data" fold (its sources, reasons and limits), opening a folded panel first. */
export async function openAbout(panel: Locator) {
  if (await panel.locator("details.evidence").count() > 0) await openEvidence(panel);
  const about = panel.locator("details.about-fold").first();
  if (await about.getAttribute("open") === null) await about.locator(":scope > summary").click();
  await expect(about).toHaveAttribute("open", "");
}
