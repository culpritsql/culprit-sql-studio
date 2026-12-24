import { ArrowRight } from "lucide-react";
import type { TableStat } from "../../gen/TableStat";
import { t } from "../../lib/i18n";
import { catalogTableKey, type TableRelations } from "../../lib/schema-model";

type TableName = Pick<TableStat, "schema" | "name">;

/** The foreign keys from this table, with whether an index backs each, and those that point to it. */
export function Relations({
  links,
  read,
  tables,
  onOpenTable,
}: {
  links: TableRelations;
  /** The scan read every foreign key. Otherwise a table without any may only look that way. */
  read: boolean;
  tables?: readonly TableName[];
  onOpenTable: (key: string) => void;
}) {
  if (links.outgoing.length === 0 && links.incoming.length === 0) return <div className="notice">{read ? t("ui.relations.none") : t("ui.relations.unread")}</div>;
  return (
    <div className="rel">
      <section>
        <h4>
          {t("ui.relations.references")} <span className="muted">{links.outgoing.length}</span>
        </h4>
        {links.outgoing.length === 0 && <p className="muted">{t("ui.relations.references_none")}</p>}
        {links.outgoing.map(({ fk, indexed, warn }) => {
          const targetKey = catalogTableKey(tables, fk.ref_schema, fk.ref_table);
          return (
            <div key={fk.name} className="rel-row">
              <div className="rel-path">
                <span className="mono rel-columns" title={fk.columns.join(", ")}>{fk.columns.join(", ")}</span>
                <ArrowRight size={14} className="muted" />
                <div className="rel-endpoint">
                  {targetKey ? (
                    <button type="button" className="rel-target" title={`${fk.ref_schema}.${fk.ref_table}`} onClick={() => onOpenTable(targetKey)}>
                      {fk.ref_schema}.{fk.ref_table}
                    </button>
                  ) : (
                    <span className="mono rel-target muted" title={`${fk.ref_schema}.${fk.ref_table}`}>
                      {fk.ref_schema}.{fk.ref_table}
                    </span>
                  )}
                  <span className="mono muted rel-columns" title={fk.ref_columns.join(", ")}>({fk.ref_columns.join(", ")})</span>
                </div>
              </div>
              <div className="rel-meta">
                <span className="muted rel-name" title={fk.name}>{fk.name}</span>
                {indexed == null ? (
                  <span className="tag" title={t("ui.relations.support_unknown_title")}>
                    {t("ui.relations.support_unknown")}
                  </span>
                ) : indexed ? (
                  <span className="tag good" title={t("ui.relations.indexed_title")}>
                    {t("ui.relations.indexed")}
                  </span>
                ) : (
                  <span className={warn ? "tag medium" : "tag"} title={t("ui.relations.not_indexed_title", { table: fk.ref_table, columns: fk.columns.join(", ") })}>
                    {t("ui.relations.not_indexed")}
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </section>
      <section>
        <h4>
          {t("ui.relations.referenced_by")} <span className="muted">{links.incoming.length}</span>
        </h4>
        {links.incoming.length === 0 && <p className="muted">{t("ui.relations.referenced_by_none")}</p>}
        {links.incoming.map((fk) => {
          const childKey = catalogTableKey(tables, fk.schema, fk.table);
          return (
            <div key={`${fk.schema}.${fk.table}.${fk.name}`} className="rel-row">
              <div className="rel-path">
                <div className="rel-endpoint">
                  {childKey ? (
                    <button type="button" className="rel-target" title={`${fk.schema}.${fk.table}`} onClick={() => onOpenTable(childKey)}>
                      {fk.schema}.{fk.table}
                    </button>
                  ) : (
                    <span className="mono rel-target muted" title={`${fk.schema}.${fk.table}`}>
                      {fk.schema}.{fk.table}
                    </span>
                  )}
                  <span className="mono muted rel-columns" title={fk.columns.join(", ")}>({fk.columns.join(", ")})</span>
                </div>
                <ArrowRight size={14} className="muted" />
                <span className="mono rel-columns" title={fk.ref_columns.join(", ")}>{fk.ref_columns.join(", ")}</span>
              </div>
              <div className="rel-meta">
                <span className="muted rel-name" title={fk.name}>{fk.name}</span>
              </div>
            </div>
          );
        })}
      </section>
    </div>
  );
}
