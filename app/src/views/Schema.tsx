import { Suspense, useState } from "react";
import { DriftPanel } from "../components/DriftPanel";
import type { Report } from "../gen/Report";
import { t } from "../lib/i18n";
import { IndexAdvisor } from "./deferred-panels";
import { TablePane, useTablePane } from "./schema/TablePane";
import { useSchemaTables } from "./schema/useSchemaTables";
import { SchemaTable } from "./SchemaTable";

export default function Schema({ report }: { report: Report }) {
  const [comparing, setComparing] = useState(false);
  const tables = useSchemaTables(report);
  const pane = useTablePane();

  if (!tables.catalog.rows.length) {
    return (
      <div className="empty">
        <h3>{t("ui.schema.no_tables")}</h3>
        <p>{t("ui.schema.no_tables_detail")}</p>
      </div>
    );
  }
  if (comparing) return <DriftPanel report={report} onClose={() => setComparing(false)} />;

  const { advising, current, openTable } = tables;
  return (
    <TablePane pane={pane} tables={tables} onCompare={() => setComparing(true)}>
      {advising ? (
        <Suspense fallback={<div className="ia" aria-busy="true" />}>
          <IndexAdvisor report={report} onOpenTable={openTable} />
        </Suspense>
      ) : current ? (
        <SchemaTable key={current.key} report={report} table={current.table} onOpenTable={openTable} />
      ) : (
        <div className="empty">{t("ui.schema.no_match", { query: tables.results.query })}</div>
      )}
    </TablePane>
  );
}
