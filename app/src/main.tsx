import { EngineBadgeLogo } from "./components/EngineBadge";
import { engineBadgeLogo } from "./lib/product-ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import "./components/plan-type-schema.css";
import { PlanViewerHostProvider } from "@culpritsql/plan-viewer";
import { copyAndTell } from "./lib/clipboard";
import { App } from "./App";
import { initializeLanguage } from "./lib/language-choice";
import * as i18n from "./lib/i18n";
import { isMac } from "./lib/keys";

function markLanguage(): void {
  document.documentElement.lang = i18n.language();
  document.documentElement.dir = i18n.locale().direction ?? "ltr";
}

// macOS draws its window buttons over the sidebar (titleBarStyle "Overlay"); Windows and Linux keep a native title bar.
document.documentElement.dataset.platform = isMac ? "mac" : "other";

async function start(): Promise<void> {
  await initializeLanguage();
  markLanguage();
  i18n.subscribe(markLanguage);
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <PlanViewerHostProvider i18n={i18n} clipboard={copyAndTell}>
        <EngineBadgeLogo value={engineBadgeLogo}><App /></EngineBadgeLogo>
      </PlanViewerHostProvider>
    </StrictMode>,
  );
}

void start();
