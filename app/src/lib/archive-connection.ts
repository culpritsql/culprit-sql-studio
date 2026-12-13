import type { SaveWarehouseConnection } from "../gen/SaveWarehouseConnection";
import type { WarehouseEndpoint } from "../gen/WarehouseEndpoint";
import type { WarehouseRecovery } from "../gen/WarehouseRecovery";
import { adxEditor, blobEditor, clickhouseEditor, s3Editor } from "./archive-adapters";
import { value } from "./archive-adapters/fields";
import { key } from "./i18n";

export type { ArchiveField } from "./archive-adapters/fields";
export type ArchiveKinds = { stores: readonly string[]; recoveries: readonly string[] };

// Require an editor and the exact generated input shape for every known variant.
const stores = { [adxEditor.kind]: adxEditor, [clickhouseEditor.kind]: clickhouseEditor } satisfies {
  [K in WarehouseEndpoint["kind"]]: { read(data: FormData): { warehouse: Extract<WarehouseEndpoint, { kind: K }>; password: string | null } };
};
const recoveries = { [blobEditor.kind]: blobEditor, [s3Editor.kind]: s3Editor } satisfies {
  [K in WarehouseRecovery["kind"]]: { read(data: FormData): Extract<WarehouseRecovery, { kind: K }> };
};

export function archiveStoreLabel(kind: string) {
  return Object.values(stores).find((entry) => entry.kind === kind)?.label ?? key("ui.common.unknown");
}

export function previewArchiveKinds(): ArchiveKinds {
  return { stores: Object.keys(stores), recoveries: Object.keys(recoveries) };
}

function supported<T extends { kind: string }>(registered: T[], installed: readonly string[]) {
  const choices = registered.filter((entry) => installed.includes(entry.kind));
  const [first] = choices;
  return first && { first, choices };
}

export function archiveForms(kinds: ArchiveKinds) {
  const store = supported(Object.values(stores), kinds.stores);
  const recovery = supported(Object.values(recoveries), kinds.recoveries);
  return store && recovery ? { store, recovery } : null;
}

export type ArchiveForms = NonNullable<ReturnType<typeof archiveForms>>;

export function archiveConnectionInput(
  data: FormData,
  store: ArchiveForms["store"]["first"],
  recovery: ArchiveForms["recovery"]["first"],
): SaveWarehouseConnection {
  const { warehouse, password } = store.read(data);
  return {
    name: value(data, "name"),
    settings: { warehouse, recovery: recovery.read(data), pipeline: value(data, "pipeline"), shard: value(data, "shard") },
    password,
  };
}
