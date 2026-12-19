import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import { savedTargetKey } from "./saved-target";

/** Legacy keys identified only the finding, so they cannot be assigned to any target safely. */
const STORAGE_KEY = "culprit.dismissed.v2";
const EMPTY: ReadonlySet<string> = new Set();

export type Dismissals = ReadonlyMap<string, ReadonlySet<string>>;
type Owner = Pick<ConnectionInfo, "name" | "engine" | "preference_scope">;

export function dismissalScope({ snapshot }: Report, owner?: Owner): string {
  const engine = snapshot.server.engine;
  if (owner?.preference_scope && owner.name === snapshot.connection && owner.engine === engine) {
    return savedTargetKey(owner);
  }
  return JSON.stringify(["report", engine, snapshot.connection, snapshot.id, snapshot.taken_at]);
}

export function dismissedFindings(dismissals: Dismissals, scope: string): ReadonlySet<string> {
  return dismissals.get(scope) ?? EMPTY;
}

export function loadDismissals(): Dismissals {
  const saved = new Map<string, Set<string>>();
  try {
    const rows: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    if (Array.isArray(rows)) {
      for (const row of rows) {
        if (!Array.isArray(row) || row.length !== 2) continue;
        const [scope, ids] = row;
        if (typeof scope === "string" && Array.isArray(ids) && ids.every((id) => typeof id === "string")) {
          saved.set(scope, new Set(ids));
        }
      }
    }
  } catch {
    // Unavailable storage leaves findings visible.
  }
  return saved;
}

export function toggleDismissal(dismissals: Dismissals, scope: string, id: string): Dismissals {
  const next = new Map(dismissals);
  const ids = new Set(dismissedFindings(dismissals, scope));
  if (!ids.delete(id)) ids.add(id);
  if (ids.size) next.set(scope, ids);
  else next.delete(scope);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(Array.from(next, ([key, values]) => [key, [...values]])));
  } catch {
    // Keep this session's preferences even if the device cannot persist them.
  }
  return next;
}
