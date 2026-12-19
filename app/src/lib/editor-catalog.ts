import type { Catalog } from "../gen/Catalog";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { EditorApi } from "./api/editor";

type Target = Pick<ConnectionInfo, "name" | "preference_scope">;

/** Keep only the most recent target's catalog. The requesting editor owns both dispatch and publication. */
export class EditorCatalog {
  private latest?: { scope: string; catalog: Catalog };

  forTarget(scope: string): Catalog | null {
    return scope && this.latest?.scope === scope ? this.latest.catalog : null;
  }

  async refresh(target: Target, client: Promise<Pick<EditorApi, "catalog">>, current: () => boolean): Promise<Catalog | null> {
    const source = await client;
    if (!current()) return null;
    const catalog = await source.catalog(target.name);
    if (!current()) return null;
    if (target.preference_scope) this.latest = { scope: target.preference_scope, catalog };
    return catalog;
  }
}
