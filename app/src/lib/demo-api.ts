import type { Api } from "./api";
import { demoActivity } from "./demo-api/activity";
import { demoConnections } from "./demo-api/connections";
import { demoEditorApi } from "./demo-api/editor";
import { loadReports } from "./demo-api/fixtures";
import { demoApprovals, demoAuthentication, demoFiles, demoUpdates, demoWarehouses } from "./demo-api/host";
import { demoPlans } from "./demo-api/plans";
import { demoReports } from "./demo-api/reports";
import { demoTimeline } from "./demo-api/timeline";
import { demoWorkspace } from "./demo-api/workspace";

export { shareSample, type ShareSample } from "./demo-api/fixtures";

function preview(flag: string): boolean {
  return import.meta.env.DEV && typeof location !== "undefined" && location.search.includes(flag);
}

/** Browser demo for UI work and screenshots. Each launch owns its connections and scans. */
export async function demoApi(): Promise<Api> {
  const workspace = demoWorkspace(await loadReports(), { firstRun: preview("first-run") });
  return {
    kind: "demo",
    ...demoConnections(workspace),
    ...demoReports(workspace),
    ...demoActivity(workspace, "postgres"),
    ...demoPlans(workspace, "mssql"),
    ...demoTimeline(workspace),
    ...demoEditorApi(workspace),
    ...demoApprovals(workspace, preview("demo-approval"), "mssql-demo"),
    ...demoUpdates(preview("demo-update")),
    ...demoAuthentication,
    ...demoFiles,
    ...demoWarehouses,
    // Reports keep the language they were saved in. UI messages use the active catalog.
    setLanguage: async () => {},
  };
}
