import { desktopWarehouses } from "./warehouses";
import { type Api, desktopRejection } from "../api";
import type { Invoke } from "../owned-requests";
import { language } from "../i18n";
import { desktopConnections } from "./connections";
import { desktopDiscovery } from "./discovery";
import { desktopAuthentication } from "./authentication";
import { desktopReports } from "./reports";
import { desktopPlans } from "./plans";
import { desktopActivity } from "./activity";
import { desktopTimeline } from "./timeline";
import { desktopEditor } from "./editor";
import { desktopFiles } from "./files";
import { desktopApprovals } from "./approvals";
import { desktopUpdates } from "./updates";
import { desktopLocalization } from "./localization";

export async function desktopApi(): Promise<Api> {
  const { invoke: tauriInvoke } = await import("@tauri-apps/api/core");
  const invoke: Invoke = async <T>(command: string, args?: Record<string, unknown>) => {
    try {
      return await tauriInvoke<T>(command, args);
    } catch (error) {
      const detail = typeof error === "object" && error !== null && "native_detail" in error ? error.native_detail : undefined;
      throw desktopRejection(error, detail);
    }
  };
  const discovery = desktopDiscovery(invoke);
  const connections = desktopConnections(invoke);
  const editor = desktopEditor(invoke);
  const files = desktopFiles(invoke);
  const localization = desktopLocalization(invoke);
  // Before anything is read: the backend words what it reads in the app's language.
  await localization.setLanguage(language());
  return {
    kind: "desktop",
    ...desktopWarehouses(invoke),
    ...connections,
    ...discovery,
    ...desktopAuthentication(invoke),
    ...desktopReports(invoke),
    ...desktopPlans(invoke),
    ...desktopActivity(invoke),
    ...desktopTimeline(invoke),
    ...editor,
    ...files,
    ...desktopApprovals(invoke),
    ...desktopUpdates(invoke),
    ...localization,
  };
}
