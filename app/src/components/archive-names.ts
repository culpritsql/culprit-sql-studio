import type { WarehouseConnectionInfo } from "../gen/WarehouseConnectionInfo";
import { archiveStoreLabel } from "../lib/archive-connection";
import { t } from "../lib/i18n";
import { nativeTextPreview } from "./NativeObservationFields";

/** A saved archive's name as typed, cut to fit a sidebar row. */
export function archiveName(name: string): string {
  return nativeTextPreview(name, 120);
}

/** Where the archive's published evidence is read from ("Azure Data Explorer"). */
export function archiveStore(archive: WarehouseConnectionInfo): string {
  return t(archiveStoreLabel(archive.settings.warehouse.kind));
}
