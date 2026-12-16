import type { ReactNode } from "react";
import { t } from "../../lib/i18n";
import "./about-fold.css";

/** "About this data": where facts came from and what they can't tell, one quiet fold below them. */
export function AboutFold({ children }: { children: ReactNode }) {
  return (
    <details className="about-fold">
      <summary>{t("ui.memory_failures.limitations")}</summary>
      <div className="about-fold-body">{children}</div>
    </details>
  );
}
