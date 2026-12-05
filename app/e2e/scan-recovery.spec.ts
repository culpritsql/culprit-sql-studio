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
      const original = {
        route: recoveryRoute, engine: "mssql" as const,
        host: { kind: "named", label: "original.fixture.invalid" } as const, port: 1433,
        database: { kind: "named", label: "orders" } as const, transport: { kind: "direct", draft: false } as const,
      };
      const unrelated = "f".repeat(32);
      let pending = "a".repeat(32);
      let acknowledged = false;
      const record = () => ({
        status: acknowledged
          ? { observation_id: null, source_quiescence_required: false, route: null }
          : { observation_id: pending, source_quiescence_required: true, route: { kind: "saved-connection" as const, name: recoveryRoute.name } },
        original_target: acknowledged ? null : original,
        recorded_at_unix_seconds: 1795777200,
      });
      client.scanRecoveryStatus = async (route) => {
        if (route.connection_id !== recoveryRoute.connection_id) throw new Error(`unrelated observation ${unrelated}`);
        return { record: record(), current_target: { kind: "known", name: "mssql-demo", matches_original: true }, can_retry: true };
      };
      client.acknowledgeScanQuiescence = async (target, id, verified) => {
        if (target.route.connection_id !== recoveryRoute.connection_id || target.route.revision !== recoveryRoute.revision
          || target.host?.kind !== "named" || target.host.label !== original.host.label
          || id !== pending || !verified) throw new Error("wrong observation");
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
    await expect(panel).toContainText("original.fixture.invalid");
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
    const original = {
      route: target, engine: "mssql" as const,
      host: { kind: "named", label: "original.fixture.invalid" } as const, port: 1433,
      database: { kind: "named", label: "orders" } as const, transport: { kind: "direct", draft: false } as const,
    };
    const id = "e".repeat(32);
    let pending = true;
    client.scanRecoveryStatus = async (route) => {
      if (route.connection_id !== target.connection_id) throw new Error("selected replacement");
      return {
        current_target: { kind: "known", name: "renamed-orders", matches_original: false },
        can_retry: false,
        record: {
          status: pending
            ? { source_quiescence_required: true, observation_id: id, route: { kind: "saved-connection", name: target.name } }
            : { source_quiescence_required: false, observation_id: null, route: null },
          original_target: pending ? original : null,
          recorded_at_unix_seconds: null,
        },
      };
    };
    client.acknowledgeScanQuiescence = async (witness, observation, verified) => {
      if (witness.route.connection_id !== target.connection_id || witness.route.revision !== target.revision
        || witness.host?.kind !== "named" || witness.host.label !== original.host.label
        || observation !== id || !verified) throw new Error("wrong observation");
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

for (const retargetAt of ["before failure", "acknowledgement", "retry", "before inspection"] as const) {
  test(`retargeting at ${retargetAt} requires a new selection before scanning`, async ({ page }) => {
    await openConnection(page, "mssql-demo");
    await waitForReport(page);
    await page.evaluate(async (when) => {
      const apiPath = "/src/lib/api.ts", storePath = "/src/lib/store.ts";
      const { api } = await import(apiPath) as typeof import("../src/lib/api");
      const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
      const client = await api();
      const ready = getState().report;
      if (ready.status !== "ready") throw new Error("missing fixture report");
      const first = { name: "mssql-demo", connection_id: "same-saved-id", revision: "first-revision" };
      const second = { ...first, revision: "second-revision" };
      const original = {
        route: first, engine: "mssql" as const,
        host: { kind: "named", label: "original.fixture.invalid" } as const, port: 1433,
        database: { kind: "named", label: "orders" } as const, transport: { kind: "direct", draft: false } as const,
      };
      const id = "c".repeat(32);
      let pending = when !== "before inspection";
      let current = when === "before failure" || when === "before inspection" ? second : first;
      let attempts = 0;
      let freshScans = 0;
      document.body.dataset.recoveryRetryAttempts = "0";
      document.body.dataset.recoveryFreshScans = "0";
      client.scanRecoveryStatus = async (target) => ({
        current_target: { kind: "known", name: current.name, matches_original: current.revision === (pending ? first : target).revision },
        can_retry: current.revision === target.revision && (!pending || first.revision === target.revision),
        record: {
          status: pending
            ? { source_quiescence_required: true, observation_id: id, route: { kind: "saved-connection", name: first.name } }
            : { source_quiescence_required: false, observation_id: null, route: null },
          original_target: pending ? original : null,
          recorded_at_unix_seconds: null,
        },
      });
      client.acknowledgeScanQuiescence = async (verified, observation, quiescent) => {
        if (verified.route.connection_id !== first.connection_id || verified.route.revision !== first.revision
          || verified.host?.kind !== "named" || verified.host.label !== original.host.label
          || observation !== id || !quiescent) throw new Error("the acknowledgement lost the original start");
        if (when === "acknowledgement") current = second;
        pending = false;
      };
      client.scan = async (name, _minutes, _population, _acquisition, _askedFor, recovery) => {
        if (name !== second.name || pending) throw new Error("scan started before verification");
        if (recovery?.retry) {
          document.body.dataset.recoveryRetryAttempts = String(++attempts);
          if (when === "retry") current = second;
          if (recovery.retry.revision !== current.revision) {
            throw { code: "query_failed", message: "The captured route changed", hint: null, detail: { "collection-stopped": "source-changed" } };
          }
          throw new Error("the replacement was adopted without reselecting it");
        }
        document.body.dataset.recoveryFreshScans = String(++freshScans);
        return ready.report;
      };
      setState({
        report: {
          status: "error", scanRecovery: current,
          error: { code: "query_failed", message: "native failure", hint: null, detail: { "collection-stopped": "cancellation-unconfirmed" } },
        },
      });
    }, retargetAt);
    const panel = page.locator(".scan-failure");
    if (retargetAt === "before inspection") {
      await expect(panel).toContainText(english["ui.scan_recovery.clear"]);
      await expect(panel.getByRole("checkbox")).toHaveCount(0);
    } else {
      await expect(panel).toContainText("original.fixture.invalid");
      await expect(panel).toContainText("c".repeat(32));
      await panel.getByRole("checkbox").check();
      const action = retargetAt === "before failure" ? english["ui.scan_recovery.acknowledge"] : english["ui.scan_recovery.resume"];
      await panel.getByRole("button", { name: action }).click();
    }
    const reselect = panel.getByRole("button", { name: english["ui.scan_recovery.reselect"] });
    await expect(reselect).toBeVisible();
    await expect(panel.getByRole("button", { name: english["ui.common.try_again"] })).toHaveCount(0);
    await expect(page.locator("body")).toHaveAttribute("data-recovery-retry-attempts", retargetAt === "retry" ? "1" : "0");
    await expect(page.locator("body")).toHaveAttribute("data-recovery-fresh-scans", "0");
    await reselect.click();
    await expect(panel).toHaveCount(0);
    await expect(page.locator("body")).toHaveAttribute("data-recovery-fresh-scans", "0");
    await page.getByRole("complementary").getByRole("button", { name: / mssql-demo \d+$/ }).click();
    await waitForReport(page);
    await expect(page.locator("body")).toHaveAttribute("data-recovery-fresh-scans", "1");
  });
}

for (const unreadableAt of ["inspection", "acknowledgement"] as const) {
  test(`recovery preserves the original SSH target when the saved store fails at ${unreadableAt}`, async ({ page }) => {
    await openConnection(page, "mssql-demo");
    await waitForReport(page);
    await page.evaluate(async (when) => {
      const apiPath = "/src/lib/api.ts", storePath = "/src/lib/store.ts";
      const { api } = await import(apiPath) as typeof import("../src/lib/api");
      const { setState } = await import(storePath) as typeof import("../src/lib/store");
      const client = await api();
      const target = { name: "mssql-demo", connection_id: "captured-ssh-connection", revision: "captured-ssh-revision" };
      const original = {
        route: target, engine: "mssql" as const,
        host: { kind: "named", label: "localhost" } as const, port: 1433, database: { kind: "masked" } as const,
        transport: { kind: "ssh", draft: when === "inspection", jump: { kind: "named", label: "original-jump.fixture.invalid" }, port: 2222 } as const,
      };
      const observation = "9".repeat(32);
      const association = when === "inspection"
        ? { kind: "saved-connection-test", name: target.name, test: "ssh" } as const
        : { kind: "saved-connection", name: target.name } as const;
      let pending = true;
      let failed = when === "inspection";
      document.body.dataset.scannedAfterStoreFailure = "false";
      client.scanRecoveryStatus = async () => ({
        current_target: failed ? { kind: "unknown" } : { kind: "known", name: target.name, matches_original: true },
        can_retry: !failed,
        record: {
          status: pending
            ? { source_quiescence_required: true, observation_id: observation, route: association }
            : { source_quiescence_required: false, observation_id: null, route: null },
          original_target: pending ? original : null,
          recorded_at_unix_seconds: null,
        },
      });
      client.acknowledgeScanQuiescence = async (verified, id, quiescent) => {
        if (JSON.stringify(verified) !== JSON.stringify(original) || id !== observation || !quiescent) {
          throw new Error("the acknowledgement lost its original SSH witness");
        }
        failed = true;
        pending = false;
      };
      client.scan = async () => {
        document.body.dataset.scannedAfterStoreFailure = "true";
        throw new Error("a scan must not start with the current route unknown");
      };
      setState({
        report: {
          status: "error", scanRecovery: target,
          error: { code: "query_failed", message: "native failure", hint: null, detail: { "collection-stopped": "cancellation-unconfirmed" } },
        },
      });
    }, unreadableAt);
    const panel = page.locator(".scan-failure");
    await expect(panel).toContainText("original-jump.fixture.invalid");
    await expect(panel).toContainText("9".repeat(32));
    await expect(panel).toContainText(english["ui.scan_recovery.masked"]);
    await expect(panel).toContainText(english["ui.scan_recovery.verify_ssh"]);
    if (unreadableAt === "inspection") {
      await expect(panel).toContainText(english["ui.scan_recovery.current_unknown"]);
      await expect(panel.getByRole("button", { name: english["ui.scan_recovery.resume"] })).toHaveCount(0);
    }
    await panel.getByRole("checkbox").check();
    const action = unreadableAt === "inspection" ? english["ui.scan_recovery.acknowledge"] : english["ui.scan_recovery.resume"];
    await panel.getByRole("button", { name: action }).click();
    await expect(panel).toContainText(english["ui.scan_recovery.clear"]);
    await expect(panel).toContainText(english["ui.scan_recovery.current_unknown"]);
    await expect(page.locator("body")).toHaveAttribute("data-scanned-after-store-failure", "false");
  });
}
