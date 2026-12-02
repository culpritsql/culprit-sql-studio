import { createRoot } from "react-dom/client";
import { EngineBadge } from "../src/components/EngineBadge";
import { ENGINES } from "../src/lib/engines";
import { remember } from "../src/lib/prefs";
import { installSeventhProfile, seventh } from "../src/test/seventh-engine";

export function showBadges() {
  installSeventhProfile();
  const element = document.createElement("section");
  Object.assign(element.style, { position: "fixed", left: "24px", top: "24px", zIndex: "100" });
  document.body.append(element);
  createRoot(element).render(
    <div data-testid="badge-samples" style={{
      width: 540, padding: 24, background: "var(--surface)", border: "1px solid var(--border)",
      borderRadius: 10, color: "var(--text)", fontFamily: "var(--sans)", fontSize: 14,
    }}>
      {(["sm", "md"] as const).map((size) =>
        <div key={size} style={{ display: "grid", gridTemplateColumns: "68px repeat(3, 1fr)", gap: 12, margin: "12px 0", alignItems: "center" }}>
          <span>{size === "sm" ? "Small" : "Medium"}</span>
          <span style={{ display: "flex", gap: 8, alignItems: "center" }}><EngineBadge engine="mssql" size={size} /> SQL Server</span>
          <span style={{ display: "flex", gap: 8, alignItems: "center" }}><EngineBadge engine={seventh} environment="production" size={size} /> Seventh</span>
          <span style={{ display: "flex", gap: 8, alignItems: "center" }}><EngineBadge engine="postgres" size={size} /> PostgreSQL</span>
        </div>,
      )}
    </div>,
  );
}

export function saveSeventhSelection() {
  installSeventhProfile();
  ENGINES.push(seventh);
  remember("culprit.new.engine", seventh);
}
