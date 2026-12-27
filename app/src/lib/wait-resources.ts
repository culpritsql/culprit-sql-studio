import type { ObservedWaitResource } from "../gen/ObservedWaitResource";
import { t } from "./i18n";

/** The server's whole name tells two locked rows of one table apart. Whoever may not see values gets `withheld-1` in its place. */
const nameOf = ({ native: { id, original } }: ObservedWaitResource) => (original == null ? id : original.startsWith(id) ? original : `${id} (${original})`);

/** The native identifier stays intact; the label describes a wait target, never its owner. */
export function waitResourceLabel(resource: ObservedWaitResource): string {
  const id = nameOf(resource);
  switch (resource.kind) {
    case "memory-page": return t("ui.live.wait_resource.memory_page", { id });
    case "page-io": return t("ui.live.wait_resource.page_io", { id });
    case "data-lock": return t("ui.live.wait_resource.data_lock", { id });
  }
}
