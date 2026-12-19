import { applyApiLanguage, confirmedApiLanguage, isArchiveWeb } from "./api";
import { loadCatalogs } from "./catalogs";
import { language, restoreLanguage, setLanguage, subscribe, t } from "./i18n";
import { LatestRequest } from "./requests";
import { invalidateReportRequests, loadConnections, reread, toast } from "./store";

function languageUnavailable(): void {
  toast(t("ui.sidebar.language_unavailable"));
}

export function chooseLanguage(code: string): void {
  void setLanguage(code).catch(languageUnavailable);
}

export async function initializeLanguage(): Promise<void> {
  await loadCatalogs().catch(languageUnavailable);
  subscribe(() => { void synchronizeLanguage(); });
  void synchronizeLanguage(false);
}

// Startup and subsequent choices share one ordered queue. Only the newest choice can republish a report.
const languageChoice = new LatestRequest();
async function synchronizeLanguage(refresh = true) {
  const owns = languageChoice.start();
  invalidateReportRequests();
  try {
    await applyApiLanguage(language());
  } catch {
    if (!owns()) return;
    // A changed fallback starts a new synchronization through the subscription below.
    restoreLanguage(confirmedApiLanguage());
    languageUnavailable();
  }
  if (owns() && refresh && !isArchiveWeb()) await Promise.allSettled([loadConnections(), reread()]);
}
