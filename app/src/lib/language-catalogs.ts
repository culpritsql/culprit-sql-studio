import { isLanguageCode } from "./language-code";
import type { Locale } from "./message-format";
import { LatestRequest, lazyResource } from "./requests";

export type LanguageMeta = Locale & { name: string; english_name: string; direction?: "ltr" | "rtl" };
export type Catalog = { _meta: LanguageMeta } & Record<string, unknown>;
export type Language = { code: string; name: string; englishName: string };
export type CatalogSource = Catalog | { meta: LanguageMeta; load: () => Promise<Catalog> };

/** A choice is visible only once its messages are available. English is always resident. */
export class LanguageCatalogs {
  private readonly sources = new Map<string, CatalogSource>();
  private readonly choice = new LatestRequest();
  private active: { code: string; catalog: Catalog };

  constructor(english: Catalog, private readonly changed: (code: string, remember: boolean) => void) {
    this.sources.set("en", english);
    this.active = { code: "en", catalog: english };
  }

  get code(): string { return this.active.code; }
  get catalog(): Catalog { return this.active.catalog; }

  register(found: Record<string, CatalogSource>): ReadonlySet<string> {
    for (const [code, source] of Object.entries(found)) {
      if (!isLanguageCode(code)) continue;
      this.sources.set(code, "_meta" in source ? source : { meta: source.meta, load: lazyResource(source.load) });
    }
    return new Set(this.sources.keys());
  }

  languages(): Language[] {
    return [...this.sources].map(([code, source]) => {
      const meta = "_meta" in source ? source._meta : source.meta;
      return { code, name: meta.name, englishName: meta.english_name };
    }).sort((a, b) => (a.code === "en" ? -1 : b.code === "en" ? 1 : a.name.localeCompare(b.name)));
  }

  async choose(code: string, remember = true): Promise<void> {
    const source = this.sources.get(code);
    if (!source) return;
    const owns = this.choice.start();
    if ("_meta" in source) {
      this.publish(code, source, remember);
      return;
    }
    let catalog: Catalog;
    try {
      catalog = await source.load();
    } catch (error) {
      if (owns()) throw error;
      return;
    }
    if (!owns()) return;
    this.sources.set(code, catalog);
    this.publish(code, catalog, remember);
  }

  /** A rejected host change can restore its last applied catalog while a newer choice loads. */
  restore(code: string): void {
    const source = this.sources.get(code);
    if (source && "_meta" in source) this.publish(code, source, true);
  }

  private publish(code: string, catalog: Catalog, remember: boolean): void {
    if (code === this.code && catalog === this.catalog) return;
    this.active = { code, catalog };
    this.changed(code, remember);
  }
}
