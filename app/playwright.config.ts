import { defineConfig, devices } from "@playwright/test";

// Interaction tests: the UI in a real browser, against the bundled demo of e2e/server.ts (the fixtures, no database).
// `bun run e2e` runs them; `bunx playwright install --only-shell chromium` fetches the browser once.
const port = process.env.CULPRIT_E2E_PORT ?? "1430";
const url = `http://localhost:${port}`;

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  // Tests seldom wait, so each of the 4 cores can carry one. The default is one for every two.
  workers: process.env.CI ? 4 : undefined,
  reporter: "list",
  use: {
    baseURL: url,
    // The app keeps still for people who ask for that. No test looks at an animation, and drawing them takes an eighth of
    // the processor time.
    contextOptions: { reducedMotion: "reduce" },
    // The trace holds the page before and after each action. A film of it as well takes a fifth of the processor time.
    trace: { mode: "retain-on-failure", screenshots: false },
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1400, height: 900 } } }],
  webServer: { command: `bun e2e/server.ts ${port}`, url, reuseExistingServer: false },
});
