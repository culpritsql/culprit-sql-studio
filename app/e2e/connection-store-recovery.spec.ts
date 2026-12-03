import { expect, test } from "@playwright/test";

test("Recovery guidance clears after the connection-list refresh succeeds", async ({ page }) => {
  const hint = "Back up the connections file, then repair or restore it offline. Culprit has left the disputed connection’s reports and passwords untouched.";
  const failure = { code: "invalid_input", message: "connections.toml is not valid: File exists", hint };
  await page.route(
    (url) => url.pathname === "/src/lib/demo-api.ts" && !url.searchParams.has("original"),
    (route) => route.fulfill({
      contentType: "application/javascript",
      body: `
        import { demoApi as original } from "/src/lib/demo-api.ts?original";
        export async function demoApi() {
          const api = await original();
          api.connections = async () => { throw ${JSON.stringify(failure)}; };
          return api;
        }`,
    }),
  );

  await page.goto("/");
  const refusal = page.getByRole("alert").filter({ hasText: failure.message });
  await expect(refusal).toBeVisible();
  await expect(refusal).toContainText(hint);

  await page.evaluate(async () => {
    const apiModule = "/src/lib/api.ts";
    const storeModule = "/src/lib/store.ts";
    const { api } = await import(apiModule);
    const { loadConnections } = await import(storeModule);
    const client = await api();
    client.connections = async () => [];
    await loadConnections();
  });
  await expect(refusal).toBeHidden();
});
