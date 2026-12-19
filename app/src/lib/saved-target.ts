import type { ConnectionInfo } from "../gen/ConnectionInfo";

/** Native commands address a saved alias only while it belongs to the displayed endpoint. */
export type SavedConnectionTarget = Pick<ConnectionInfo, "name" | "preference_scope">;

/** Explicitly project even if the caller passed a full saved row. */
export function savedConnectionTarget({ name, preference_scope }: SavedConnectionTarget): SavedConnectionTarget {
  return { name, preference_scope };
}

/** A form, including its confirmation and password fields, belongs to one displayed alias and endpoint. */
export function connectionDraftKey(target: SavedConnectionTarget): string {
  return JSON.stringify(savedConnectionTarget(target));
}

export type SavedTarget = Pick<ConnectionInfo, "engine" | "preference_scope">;

/** Device preferences belong to the saved endpoint across renames and credential changes. */
export function savedTargetKey(target: SavedTarget): string {
  return JSON.stringify(["target", target.engine, target.preference_scope]);
}

export function sameSavedTarget(a: SavedTarget, b: SavedTarget): boolean {
  return !!a.preference_scope && savedTargetKey(a) === savedTargetKey(b);
}
