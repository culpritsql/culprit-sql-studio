import { isLanguageCode } from "./language-code";
import type { Locale } from "./message-format";
import { waitForShared } from "./requests";

export type LanguageMeta = Locale & { name: string; english_name: string; direction?: "ltr" | "rtl" };
export type Catalog = { _meta: LanguageMeta } & Record<string, unknown>;
export type Language = { code: string; name: string; englishName: string };
export type CatalogSource = Catalog | { meta: LanguageMeta; load: () => Promise<Catalog> };

const CATALOG_TIMEOUT_MS = 10_000;

type CatalogLoad = {
  code: string;
  remember: boolean;
  controller: AbortController;
  result: Promise<void>;
  settled: Promise<void>;
};

/** A choice is visible only once its messages are available. English is always resident. */
export class LanguageCatalogs {
  private readonly sources = new Map<string, CatalogSource>();
  private loading?: CatalogLoad;
  private active: { code: string; catalog: Catalog };

  constructor(
    english: Catalog,
    private readonly changed: (code: string, remember: boolean) => void,
    private readonly pendingChanged: () => void = () => {},
    private readonly timeoutMs = CATALOG_TIMEOUT_MS,
  ) {
    this.sources.set("en", english);
    this.active = { code: "en", catalog: english };
  }

  get pendingCode(): string | undefined { return this.loading?.code; }
  get pending(): Promise<void> | undefined { return this.loading?.settled; }
  get code(): string { return this.active.code; }
  get catalog(): Catalog { return this.active.catalog; }

  register(found: Record<string, CatalogSource>): ReadonlySet<string> {
    for (const [code, source] of Object.entries(found)) {
      if (!isLanguageCode(code)) continue;
      this.sources.set(code, source);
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
    if (this.loading?.code === code) {
      this.loading.remember = remember;
      return this.loading.result;
    }
    this.loading?.controller.abort();
    if ("_meta" in source) {
      const wasLoading = !!this.loading;
      this.loading = undefined;
      this.publish(code, source, remember);
      if (wasLoading) this.pendingChanged();
      return;
    }

    const controller = new AbortController();
    const result = this.install(code, source.load, controller);
    // Only the picker reports an error. Reads can continue in the displayed language.
    this.loading = { code, remember, controller, result, settled: result.catch(() => {}) };
    this.pendingChanged();
    return result;
  }

  private async install(code: string, load: () => Promise<Catalog>, controller: AbortController): Promise<void> {
    const timer = setTimeout(() => controller.abort(new Error("Catalog load timed out")), this.timeoutMs);
    try {
      const catalog = await waitForShared(Promise.resolve().then(load), controller.signal);
      if (this.loading?.controller !== controller) return;
      this.sources.set(code, catalog);
      this.publish(code, catalog, this.loading.remember);
    } catch (error) {
      if (this.loading?.controller === controller) throw error;
    } finally {
      clearTimeout(timer);
      if (this.loading?.controller === controller) {
        this.loading = undefined;
        this.pendingChanged();
      }
    }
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
