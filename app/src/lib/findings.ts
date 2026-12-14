import type { Finding } from "../gen/Finding";
import type { IndexStat } from "../gen/IndexStat";
import type { TableStat } from "../gen/TableStat";
import { t } from "./i18n";

type CatalogTable = Pick<IndexStat, "schema" | "table">;

/** Supporting objects may span several tables. Only a unanimous owner can supply a table link. */
export function findingTable(finding: Finding): CatalogTable | undefined {
  if (finding.subject.kind !== "table" && finding.subject.kind !== "index") return undefined;
  let owner: CatalogTable | undefined;
  for (const ref of finding.facts?.catalog_refs ?? []) {
    if (ref.kind === "sequence") continue;
    if (owner && (owner.schema !== ref.schema || owner.table !== ref.table)) return undefined;
    owner = ref;
  }
  return owner;
}

export function concernsTable(finding: Finding, table: TableStat): boolean {
  const owner = findingTable(finding);
  return owner !== undefined && owner.schema === table.schema && owner.table === table.name;
}

export function regressedQueryIds(findings: readonly Finding[]): Set<string> {
  return new Set(findings
    .filter((finding) => finding.facts?.refine_role === "regression")
    .flatMap((finding) => finding.queries.map((query) => query.id)));
}

/** What a person can do with a finding: an inactive one is history, whatever its classification. */
export function actionability(f: Finding): Finding["actionability"] {
  return f.inactive ? "history" : f.actionability;
}
export function isActionable(f: Finding): boolean {
  return !f.inactive && ["needs-attention", "optional-improvement"].includes(actionability(f));
}
export function actionLabel(f: Finding): string {
  if (f.inactive) return t("ui.findings.stopped_running");
  switch (actionability(f)) {
    case "needs-attention":
      return t("ui.findings.needs_attention");
    case "optional-improvement":
      return t("ui.findings.optional_improvement");
    case "information":
      return t("ui.findings.information");
    case "history":
      return t("ui.findings.history");
  }
}
