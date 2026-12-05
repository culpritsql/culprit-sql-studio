import { expect, test } from "@playwright/test";
import type { ApiError } from "../src/lib/api";
import english from "../../locales/en.json" with { type: "json" };
import { openConnection, waitForReport } from "./demo";

for (const saved of [false, true]) {
  test(`long scan errors keep the retry and the original response accessible ${saved ? "with" : "without"} a saved report`, async ({ page }) => {
    await page.setViewportSize({ width: 960, height: 600 });
    await openConnection(page, "mssql-demo");
    await waitForReport(page);
    const message = `Client IP denied.\n${"a".repeat(5000)}\nEnd of response.`;
    const hint = english["provider.mssql.error.firewall.hint"];
    await page.evaluate(async ({ saved, message, hint }) => {
      const storePath = "/src/lib/store.ts", apiPath = "/src/lib/api.ts";
      const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
      const { api } = await import(apiPath) as typeof import("../src/lib/api");
      const ready = getState().report;
      if (ready.status !== "ready") throw new Error("missing fixture report");
      const error: ApiError = { code: "connection_failed", message, hint };
      (await api()).scan = async () => ready.report;
      setState({ report: saved ? { ...ready, scanError: error } : { status: "error", error } });
    }, { saved, message, hint });
    if (saved) {
      const notice = page.locator(".saved-scan-notice > summary");
      await expect(notice).toContainText(hint);
      await notice.click();
    }
    const panel = page.locator(".scan-failure");
    const retry = panel.getByRole("button", { name: english["ui.common.try_again"] });
    await expect(retry).toBeInViewport({ ratio: 1 });
    const details = panel.getByText(english["ui.scan_recovery.full_error"], { exact: true });
    await details.focus();
    await page.keyboard.press("Enter");
    const original = panel.getByRole("textbox", { name: english["ui.scan_recovery.full_error"] });
    await expect(original).toHaveValue(message);
    expect(await original.evaluate((el) => el.scrollWidth === el.clientWidth && el.scrollHeight > el.clientHeight)).toBe(true);
    await retry.click();
    await expect(panel).toHaveCount(0);
  });
}

for (const saved of [false, true]) {
  test(`a paused scan recovers the exact observation ${saved ? "alongside a saved report" : "without a saved report"}`, async ({ page }, info) => {
    await openConnection(page, "mssql-demo");
    await waitForReport(page);
    await page.evaluate(async (hasSaved) => {
      const apiPath = "/src/lib/api.ts", storePath = "/src/lib/store.ts", fixturePath = "/src/test/provider-acquisition.ts";
      const { api } = await import(apiPath) as typeof import("../src/lib/api");
      const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
      const { currentAcquisition } = await import(fixturePath) as typeof import("../src/test/provider-acquisition");
      const client = await api();
      const ready = getState().report;
      if (ready.status !== "ready") throw new Error("missing fixture report");
      const error: ApiError = { code: "query_failed", message: "native failure", hint: "CLI-only hint", detail: { "collection-stopped": "cancellation-unconfirmed" } };
      const acquisition = currentAcquisition(0);
      const recoveryRoute = { name: "mssql-demo", connection_id: "captured-connection", revision: "captured-revision" };
      const unrelated = "f".repeat(32);
      let pending = "a".repeat(32);
      let acknowledged = false;
      const record = () => ({
        status: { observation_id: pending, source_quiescence_required: true, route: { kind: "saved-connection" as const, name: "original-connection" } },
        recorded_at_unix_seconds: 1795777200,
      });
      client.scanRecoveryStatus = async (route) => {
        if (route.connection_id !== recoveryRoute.connection_id) throw new Error(`unrelated observation ${unrelated}`);
        return { record: record(), current_name: "mssql-demo", can_retry: true };
      };
      client.acknowledgeScanQuiescence = async (route, id, verified) => {
        if (route.connection_id !== recoveryRoute.connection_id || id !== pending || !verified) throw new Error("wrong observation");
        if (pending.startsWith("a")) {
          pending = "b".repeat(32);
          throw new Error("The pending observation changed.");
        }
        acknowledged = true;
      };
      client.scan = async (name, _minutes, _population, _acquisition, _askedFor, recovery) => {
        const retry = recovery?.retry;
        if (!retry || !acknowledged || name !== recoveryRoute.name || retry.revision !== recoveryRoute.revision
          || retry.connection_id !== recoveryRoute.connection_id) throw new Error("scan lost the acknowledged route");
        return ready.report;
      };
      setState({ report: hasSaved ? { ...ready, scanError: error, scanAcquisition: acquisition, scanRecovery: recoveryRoute }
        : { status: "error", error, acquisition, scanRecovery: recoveryRoute } });
    }, saved);
    if (saved) {
      await expect(page.locator('[data-tile="health"]')).toBeVisible();
      await page.locator(".saved-scan-notice > summary").click();
    }
    const panel = page.locator(".scan-failure");
    await expect(panel).toContainText("original-connection");
    await expect(panel).toContainText("a".repeat(32));
    await expect(panel).not.toContainText("f".repeat(32));
    await expect(panel).not.toContainText("CLI-only hint");
    await expect(panel.getByText(english["view.provider_acquisition.title"], { exact: true }).first()).not.toBeVisible();
    const resume = panel.getByRole("button", { name: english["ui.scan_recovery.resume"] });
    await expect(resume).toBeDisabled();
    await page.screenshot({ path: info.outputPath("scan-recovery.png") });
    await panel.getByRole("checkbox").check();
    await resume.click();
    await expect(panel.getByRole("alert")).toHaveText("The pending observation changed.");
    await panel.getByRole("button", { name: english["ui.scan_recovery.refresh"] }).click();
    await expect(panel).toContainText("b".repeat(32));
    await expect(resume).toBeDisabled();
    await panel.getByRole("checkbox").check();
    await resume.click();
    await waitForReport(page);
    await expect(panel).toHaveCount(0);
    await expect(page.locator('[data-tile="health"]')).toBeVisible();
  });
}

test("recovery shows the historical alias and acknowledges it without scanning its replacement", async ({ page }) => {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  await page.evaluate(async () => {
    const apiPath = "/src/lib/api.ts", storePath = "/src/lib/store.ts";
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const { setState } = await import(storePath) as typeof import("../src/lib/store");
    const client = await api();
    const target = { name: "mssql-demo", connection_id: "saved-before-rename", revision: "original-revision" };
    const id = "e".repeat(32);
    let pending = true;
    client.scanRecoveryStatus = async (route) => {
      if (route.connection_id !== target.connection_id) throw new Error("selected replacement");
      return {
        current_name: "renamed-orders",
        can_retry: false,
        record: {
          status: pending
            ? { source_quiescence_required: true, observation_id: id, route: { kind: "saved-connection", name: target.name } }
            : { source_quiescence_required: false, observation_id: null, route: null },
          recorded_at_unix_seconds: null,
        },
      };
    };
    client.acknowledgeScanQuiescence = async (route, observation, verified) => {
      if (route.connection_id !== target.connection_id || observation !== id || !verified) throw new Error("wrong observation");
      pending = false;
    };
    client.scan = async () => {
      throw new Error("the replacement must not be scanned");
    };
    setState({
      report: {
        status: "error", scanRecovery: target,
        error: { code: "query_failed", message: "native failure", hint: null, detail: { "collection-stopped": "cancellation-unconfirmed" } },
      },
    });
  });
  const panel = page.locator(".scan-failure");
  await expect(panel).toContainText("mssql-demo");
  await expect(panel).toContainText("renamed-orders");
  await expect(panel.getByRole("button", { name: english["ui.scan_recovery.resume"] })).toHaveCount(0);
  await panel.getByRole("checkbox").check();
  await panel.getByRole("button", { name: english["ui.scan_recovery.acknowledge"] }).click();
  await expect(panel).toContainText(english["ui.scan_recovery.clear"]);
  await expect(panel.getByRole("button", { name: english["ui.common.try_again"] })).toHaveCount(0);
});
