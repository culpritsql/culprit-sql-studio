import { applyApiLanguage, confirmedApiLanguage, isArchiveWeb } from "./api";
import { loadCatalogs } from "./catalogs";
import { language, pendingLanguage, restoreLanguage, setLanguage, subscribe, t } from "./i18n";
import { LatestRequest } from "./requests";
import { invalidateReportRequests, loadConnections, reread, toast } from "./store";

function languageUnavailable(): void {
  toast(t("ui.sidebar.language_unavailable"));
}

export function chooseLanguage(code: string): void {
  if (!pendingLanguage() && code === language()) return;
  // Claim the reread now. Its API waits for messages and the host, while any later scan takes precedence.
  invalidateReportRequests();
  void setLanguage(code).catch(languageUnavailable);
  if (!isArchiveWeb()) void Promise.allSettled([loadConnections(), reread()]);
}

export async function initializeLanguage(): Promise<void> {
  await loadCatalogs().catch(languageUnavailable);
  subscribe(() => { void synchronizeLanguage(); });
  void synchronizeLanguage();
}

// Startup and subsequent choices share one ordered queue. Only the newest application can roll back a refused language.
const languageChoice = new LatestRequest();
async function synchronizeLanguage() {
  const owns = languageChoice.start();
  try {
    await applyApiLanguage(language());
  } catch {
    if (!owns()) return;
    // A changed fallback starts a new synchronization through the subscription.
    restoreLanguage(confirmedApiLanguage());
    languageUnavailable();
  }
}
