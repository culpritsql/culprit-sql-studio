import catalogInputs from "../../../crates/culprit-model/locales/inputs.json" with { type: "json" };
import { type Catalog, registerCatalogs } from "./i18n";

/**
 * Load the UI projection of the owner catalogs. dev/catalog.py assembles these files from the fragments,
 * and Vite's UI catalog plugin keeps only the keys the frontend can render.
 */
export function loadCatalogs(): void {
  const bundles = import.meta.glob<Catalog>("../../../locales/*.json", { eager: true, import: "default" });
  const catalogs: Record<string, Catalog> = {};
  for (const code of catalogInputs.languages) {
    const bundle = bundles[`../../../locales/${code}.json`];
    if (!bundle) throw new Error(`Missing generated locale bundle: ${code}`);
    catalogs[code] = bundle;
  }
  registerCatalogs(catalogs);
}
