import type { Report } from "../gen/Report";
import { t } from "./i18n";
import { queryLookup } from "./report-workload";
import { setState } from "./store";

export type QueryLink = (id: string) => { disabled: boolean; title?: string; onClick?: () => void };

/** A recorded summary may still be useful even when its query cannot be opened. */
export function queryLinks(report: Report, afterOpen?: () => void): QueryLink {
  const byId = queryLookup(report.snapshot.workload?.queries);
  return (id) => {
    if (!byId(id)) return { disabled: true };
    return {
      disabled: false,
      title: t("ui.common.open_in_queries"),
      onClick: () => {
        setState({ view: "queries", query: id });
        afterOpen?.();
      },
    };
  };
}
