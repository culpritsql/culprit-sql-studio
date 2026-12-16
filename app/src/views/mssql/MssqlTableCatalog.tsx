import type { ReactNode } from "react";
import { TagDetails } from "../../components/ui/TagDetails";
import type { Engine } from "../../gen/Engine";
import type { SourceState } from "../../gen/SourceState";
import { t } from "../../lib/i18n";

/**
 * A SQL Server table property as a header tag that opens its catalog details. Source availability stays separate
 * from the table's values: a refused read shows nothing, a partial or unknown one says so inside.
 */
export function MssqlTableCatalog({ engine, sourceState, label, title, children, sourceQualifiedElsewhere = false }: {
  engine: Engine; sourceState: SourceState | null; label: string; title: string; children: ReactNode; sourceQualifiedElsewhere?: boolean;
}) {
  if (engine !== "mssql" || (sourceState !== null && sourceState !== "collected" && sourceState !== "partial")) return null;
  return <TagDetails label={label} title={title}>
    {children}
    {!sourceQualifiedElsewhere && sourceState === "partial" && <p className="muted">{t("view.table_catalog.partial")}</p>}
    {!sourceQualifiedElsewhere && sourceState === null && <p className="muted">{t("view.table_catalog.unknown_source")}</p>}
  </TagDetails>;
}
