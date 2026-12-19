import type { ConnectionInfo } from "../gen/ConnectionInfo";

export type SavedTarget = Pick<ConnectionInfo, "engine" | "preference_scope">;

/** Device preferences belong to the saved endpoint across renames and credential changes. */
export function savedTargetKey(target: SavedTarget): string {
  return JSON.stringify(["target", target.engine, target.preference_scope]);
}

export function sameSavedTarget(a: SavedTarget, b: SavedTarget): boolean {
  return !!a.preference_scope && savedTargetKey(a) === savedTargetKey(b);
}
