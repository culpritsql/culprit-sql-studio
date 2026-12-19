import catalogInputs from "../../../crates/culprit-model/locales/inputs.json" with { type: "json" };
import { type Catalog, type CatalogSource, type LanguageMeta, registerCatalogs } from "./i18n";

/** The menu needs every language name. Only English and the active choice need messages at startup. */
export function loadCatalogs(): Promise<void> {
  const metadata = import.meta.glob<LanguageMeta>("../../../locales/*.json", { eager: true, import: "default", query: "?language-meta" });
  const messages = import.meta.glob<Catalog>(["../../../locales/*.json", "!../../../locales/en.json"], { import: "default" });
  const sources: Record<string, CatalogSource> = {};
  for (const code of catalogInputs.languages) {
    if (code === "en") continue;
    const path = `../../../locales/${code}.json`;
    const meta = metadata[path];
    const load = messages[path];
    if (!meta || !load) throw new Error(`Missing generated locale bundle: ${code}`);
    sources[code] = { meta, load };
  }
  return registerCatalogs(sources);
}
