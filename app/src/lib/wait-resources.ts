import type { ObservedWaitResource } from "../gen/ObservedWaitResource";
import { t } from "./i18n";

/** The hash of a locked row's key tells two rows of one table apart. Whoever may not see values doesn't get it. */
const nameOf = ({ native: { id, qualifiers } }: ObservedWaitResource) => (qualifiers.value_hash ? `${id} (${qualifiers.value_hash})` : id);

/** The native identifier stays intact; the label describes a wait target, never its owner. */
export function waitResourceLabel(resource: ObservedWaitResource): string {
  const id = nameOf(resource);
  switch (resource.kind) {
    case "memory-page": return t("ui.live.wait_resource.memory_page", { id });
    case "page-io": return t("ui.live.wait_resource.page_io", { id });
    case "data-lock": return t("ui.live.wait_resource.data_lock", { id });
  }
}
