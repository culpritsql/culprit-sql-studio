import type { Catalog } from "../gen/Catalog";
import type { EditorApi } from "./api/editor";
import type { SavedConnectionTarget } from "./saved-target";

/** Keep only the most recent target's catalog. The requesting editor owns both dispatch and publication. */
export class EditorCatalog {
  private latest?: { scope: string; catalog: Catalog };

  forTarget(scope: string): Catalog | null {
    return scope && this.latest?.scope === scope ? this.latest.catalog : null;
  }

  async refresh(target: SavedConnectionTarget, client: Promise<Pick<EditorApi, "catalog">>, current: () => boolean): Promise<Catalog | null> {
    const source = await client;
    if (!current()) return null;
    const catalog = await source.catalog(target);
    if (!current()) return null;
    if (target.preference_scope) this.latest = { scope: target.preference_scope, catalog };
    return catalog;
  }
}
