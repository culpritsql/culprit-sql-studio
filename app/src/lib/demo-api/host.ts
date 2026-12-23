import type { ApprovalRequest } from "../../gen/ApprovalRequest";
import type { ApprovalsApi } from "../api/approvals";
import type { AuthenticationApi } from "../api/authentication";
import type { FilesApi } from "../api/files";
import type { UpdateProgress, UpdatesApi } from "../api/updates";
import type { WarehousesApi } from "../api/warehouses";
import { previewArchiveKinds } from "../archive-connection";
import { t } from "../i18n";
import { delay, desktopOnly, unsupported } from "./availability";
import { incidentSample } from "./fixtures";
import type { DemoWorkspace } from "./workspace";

const archiveUnavailable = () => desktopOnly(t("ui.archives.desktop_only"));

export const demoWarehouses: WarehousesApi = {
  warehouseConnectionKinds: async () => previewArchiveKinds(),
  warehouseConnections: async () => [],
  addWarehouseConnection: archiveUnavailable,
  removeWarehouseConnection: archiveUnavailable,
  warehouseFleet: archiveUnavailable,
  warehouseResources: archiveUnavailable,
  warehouseWindow: archiveUnavailable,
  warehouseWindowComparison: archiveUnavailable,
  warehouseArtifacts: archiveUnavailable,
  warehouseIncident: archiveUnavailable,
};

export const demoFiles: FilesApi = {
  saveFile: async (name, contents) => {
    const url = URL.createObjectURL(new Blob([contents], { type: name.endsWith(".csv") ? "text/csv;charset=utf-8" : name.endsWith(".json") ? "application/json" : "text/plain" }));
    const link = Object.assign(document.createElement("a"), { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return name;
  },
  screenshot: () => desktopOnly(t("ui.demo_api.screenshot")),
  openNativeEvents: () => desktopOnly(t("native_events.import.open")),
  openIncidentHistory: async (signal) => {
    if (!import.meta.env.DEV) return unsupported();
    if (signal?.aborted) throw new DOMException("Request canceled", "AbortError");
    const sample = await incidentSample();
    if (signal?.aborted) throw new DOMException("Request canceled", "AbortError");
    return sample ? structuredClone(sample) : unsupported();
  },
  chooseQueryLog: unsupported,
  chooseDatabaseFile: unsupported,
  chooseCaCertificate: () => desktopOnly(t("ui.connection_security.choose_ca")),
  chooseSshIdentity: () => desktopOnly(t("ui.demo_api.ssh_identity")),
};

export const demoAuthentication: AuthenticationApi = {
  onSignIn: async (listener) => {
    // `?demo-sign-in` previews the Microsoft Entra ID device-code dialog.
    if (typeof location === "undefined" || !location.search.includes("demo-sign-in")) return () => {};
    const timer = setTimeout(
      () =>
        listener({
          state: "code",
          prompt: {
            user_code: "C7XQ-4PLM",
            verification_uri: "https://microsoft.com/devicelogin",
            message: "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code C7XQ-4PLM to authenticate.",
            expires_in_secs: 900,
          },
        }),
      400,
    );
    return () => clearTimeout(timer);
  },
  cancelSignIn: async () => {},
  openSignInPage: async () => {},
};

export function demoApprovals(
  { connections, editConnection }: Pick<DemoWorkspace, "connections" | "editConnection">,
  enabled: boolean,
  defaultName: string,
): ApprovalsApi {
  const first = connections()[0];
  let demoApproval: ApprovalRequest | null = enabled
    ? {
        id: "0".repeat(32),
        connection: first?.name ?? defaultName,
        environment: first?.environment ?? "staging",
        tool: "run_query",
        sql: "SELECT segment, COUNT(*) AS customers\nFROM shop.customers\nWHERE email LIKE '%@example.com'\nGROUP BY segment",
        hash: "",
        client: "claude-code",
        requested_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      }
    : null;
  return {
    setAgentAccess: async (target, access) => editConnection(target, (current) => ({ ...current, agent_access: access })),
    pendingApprovals: async () => (demoApproval ? [demoApproval] : []),
    decideApproval: async () => {
      demoApproval = null;
    },
  };
}

export function demoUpdates(enabled: boolean): UpdatesApi {
  const updateListeners = new Set<(progress: UpdateProgress) => void>();
  return {
    checkUpdate: async () => (enabled ? { version: "0.2.1", current: "0.2.0", notes: "### Updates itself\n\n- A sample release." } : null),
    installUpdate: async () => {
      const total = 18_000_000;
      for (let downloaded = 0; downloaded <= total; downloaded += total / 20) {
        updateListeners.forEach((listener) => listener({ downloaded, total }));
        await delay(120);
      }
    },
    onUpdateProgress: async (listener) => {
      updateListeners.add(listener);
      return () => updateListeners.delete(listener);
    },
    restartApp: async () => window.location.reload(),
  };
}
