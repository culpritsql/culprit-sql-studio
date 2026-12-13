import { createArchiveClient, createArchivePlanClient } from "../../../../packages/culprit-archive-client/src/index";
import type { Api, ApiError } from "../api";
import { language, t } from "../i18n";
import type { Invoke } from "../owned-requests";
import { desktopActivity } from "./activity";
import { desktopApprovals } from "./approvals";
import { desktopConnections } from "./connections";
import { desktopDiscovery } from "./discovery";
import { desktopEditor } from "./editor";
import { desktopFiles } from "./files";
import { desktopPlans } from "./plans";
import { desktopReports } from "./reports";
import { desktopTimeline } from "./timeline";

function readOnly<T>(): Promise<T> {
  const err: ApiError = { code: "permission_denied", message: t("archive_web.http.read_only"), hint: null };
  return Promise.reject(err);
}

const deny: Invoke = () => readOnly();

async function downloadInBrowser(name: string, contents: string): Promise<string> {
  const mime = name.endsWith(".csv")
    ? "text/csv;charset=utf-8"
    : name.endsWith(".json")
      ? "application/json"
      : name.endsWith(".html")
        ? "text/html;charset=utf-8"
        : "text/plain;charset=utf-8";
  const url = URL.createObjectURL(new Blob([contents], { type: mime }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return name;
}

/** Fail-closed HTTP client for `culprit-archive-web`: never imports or falls back to `demoApi`. */
export async function archiveWebApi(): Promise<Api> {
  let currentLang = language();

  async function requestJson<T>(method: "GET" | "POST", url: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const response = await fetch(url, {
      method,
      headers: {
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        "x-culprit-lang": currentLang,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });
    const payload: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      if (typeof payload === "object" && payload !== null && "code" in payload && "message" in payload) {
        throw payload as ApiError;
      }
      const fallbackError: ApiError = {
        code: response.status === 401 || response.status === 403 ? "permission_denied" : "internal",
        message: `HTTP ${response.status}`,
        hint: null,
      };
      throw fallbackError;
    }
    return payload as T;
  }

  const archivePlans = createArchivePlanClient(requestJson);
  return {
    kind: "archive-web",
    ...desktopConnections(deny),
    ...desktopDiscovery(deny),
    ...desktopReports(deny),
    ...desktopPlans(deny),
    ...desktopActivity(deny),
    ...desktopTimeline(deny),
    ...desktopEditor(deny),
    ...desktopFiles(deny),
    ...desktopApprovals(deny),
    connections: async () => [],
    savedQueries: async () => [],
    pendingApprovals: async () => [],
    checks: async () => [],
    onSignIn: async () => () => {},
    cancelSignIn: readOnly,
    openSignInPage: readOnly,
    checkUpdate: async () => null,
    installUpdate: readOnly,
    onUpdateProgress: async () => () => {},
    restartApp: readOnly,
    saveFile: downloadInBrowser,
    warehouseConnectionKinds: readOnly,
    addWarehouseConnection: readOnly,
    removeWarehouseConnection: readOnly,
    ...createArchiveClient(requestJson),
    ...archivePlans,
    // Archive comparisons have no catalog connection attributable to either saved plan.
    diffPlans: (a, b, nameA, nameB, _sources, signal) => archivePlans.diffPlans(a, b, nameA, nameB, null, signal),
    exportDiff: (a, b, nameA, nameB, format, options) => archivePlans.exportDiff(a, b, nameA, nameB, format, options),
    setLanguage: async (code) => {
      currentLang = code;
    },
  };
}
