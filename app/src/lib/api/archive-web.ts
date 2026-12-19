import { createArchiveClient, createArchivePlanClient, createArchiveTransport } from "../../../../packages/culprit-archive-client/src/index";
import type { ApiError, ArchiveWebApi } from "../api";
import { language, t } from "../i18n";

function httpError(status: number, payload: unknown): ApiError {
  if (typeof payload === "object" && payload !== null &&
    "code" in payload && typeof payload.code === "string" && "message" in payload && typeof payload.message === "string") {
    return payload as ApiError;
  }
  return {
    code: status === 401 || status === 403 ? "permission_denied" : "internal",
    message: `HTTP ${status}`,
    hint: null,
  };
}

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

/** The web host exposes only archive reads, portable plan operations and local downloads. */
export async function archiveWebApi(): Promise<ArchiveWebApi> {
  let currentLang = language();
  const requestJson = createArchiveTransport({
    language: () => currentLang,
    httpError,
    invalidResponse: () => new Error(t("ui.archives.invalid_response")),
  });
  const archivePlans = createArchivePlanClient(requestJson);
  return {
    kind: "archive-web",
    saveFile: downloadInBrowser,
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
