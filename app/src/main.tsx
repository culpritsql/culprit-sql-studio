import { EngineBadgeLogo } from "./components/EngineBadge";
import { engineBadgeLogo } from "./lib/product-ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import "./components/plan-type-schema.css";
import "./lib/clipboard";
import { App } from "./App";
import { initializeLanguage } from "./lib/language-choice";
import { language, locale, subscribe } from "./lib/i18n";
import { isMac } from "./lib/keys";

function markLanguage(): void {
  document.documentElement.lang = language();
  document.documentElement.dir = locale().direction ?? "ltr";
}

// macOS draws its window buttons over the sidebar (titleBarStyle "Overlay"); Windows and Linux keep a native title bar.
document.documentElement.dataset.platform = isMac ? "mac" : "other";

async function start(): Promise<void> {
  await initializeLanguage();
  markLanguage();
  subscribe(markLanguage);
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <EngineBadgeLogo value={engineBadgeLogo}><App /></EngineBadgeLogo>
    </StrictMode>,
  );
}

void start();
