import { EngineBadgeLogo } from "./components/EngineBadge";
import { engineBadgeLogo } from "./lib/product-ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import "./components/plan-type-schema.css";
import "./lib/clipboard";
import { App } from "./App";
import { loadCatalogs } from "./lib/catalogs";
import { applyApiLanguage, confirmedApiLanguage, isArchiveWeb } from "./lib/api";
import { language, locale, setLanguage, subscribe, t } from "./lib/i18n";
import { LatestRequest } from "./lib/requests";
import { invalidateReportRequests, loadConnections, reread, toast } from "./lib/store";
import { isMac } from "./lib/keys";

// Every locales/*.json is a language; the page says which one it is in, for screen readers and hyphenation.
loadCatalogs();
const markLanguage = () => {
  document.documentElement.lang = language();
  document.documentElement.dir = locale().direction ?? "ltr";
};
markLanguage();
subscribe(markLanguage);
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
    setLanguage(confirmedApiLanguage());
    toast(t("ui.sidebar.language_unavailable"));
  }
  if (owns() && refresh && !isArchiveWeb()) await Promise.allSettled([loadConnections(), reread()]);
}
subscribe(() => { void synchronizeLanguage(); });
void synchronizeLanguage(false);

// macOS draws its window buttons over the sidebar (titleBarStyle "Overlay"); Windows and Linux keep a native title bar.
document.documentElement.dataset.platform = isMac ? "mac" : "other";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <EngineBadgeLogo value={engineBadgeLogo}><App /></EngineBadgeLogo>
  </StrictMode>,
);
