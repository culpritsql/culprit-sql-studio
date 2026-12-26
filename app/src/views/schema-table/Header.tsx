import { evidencePresentation } from "../../lib/engines";
import { ChevronRight, Copy } from "lucide-react";
import { useState } from "react";
import { TableFact as Fact } from "../../components/EvidenceLayout";
import { TableSignalFacts } from "../report-evidence";
import { enginePanels, NativeSchemaTableHeaderPanels, NativeSchemaTableTags } from "../engine-panels";
import type { Report } from "../../gen/Report";
import type { TableStat } from "../../gen/TableStat";
import { copyAndTell } from "../../lib/clipboard";
import { ago, bytes, count, percent } from "../../lib/format";
import { tableSignalWarning } from "../../lib/health";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import { tableFindings, tableLabel } from "../../lib/schema-model";
import { openFinding } from "../../lib/navigation";

/** The table's name, size, activity and what Culprit found about it, above the tabs. */
export function Header({ report, table, findings }: { report: Report; table: TableStat; findings: ReturnType<typeof tableFindings> }) {
  const [all, setAll] = useState(false);
  const { snapshot } = report;
  const heading = enginePanels(snapshot.server.engine)?.schemaTableHeading?.(table);
  const tableSourceState = snapshot.sources?.find((source) => source.source === SOURCE_IDS.TABLES)?.state ?? null;
  const data = table.data_bytes ?? 0;
  const index = table.index_bytes ?? 0;
  // An unknown part is named as such, and leaves nothing to add up or to draw.
  const total = table.data_bytes == null || table.index_bytes == null ? null : data + index;
  const split = { data: bytes(table.data_bytes), indexes: bytes(table.index_bytes) };
  // How the rows' own data splits between the rows and the large values kept apart from them, where the engine says.
  const large = table.lob_bytes == null ? null : table.lob_bytes + (table.overflow_bytes ?? 0);
  const own = large == null || table.in_row_bytes == null ? null : table.in_row_bytes + large;
  const averageRow = own != null && own > 0 && table.rows != null && table.rows >= 1 ? own / table.rows : null;
  // SQL Server keeps statistics per object, not per table: show the stalest one Culprit read for this table.
  const stats = snapshot.statistics.filter((s) => s.schema === table.schema && s.table === table.name && s.last_updated);
  const stalest = stats.reduce<string | null>((oldest, s) => (oldest == null || (s.last_updated ?? "") < oldest ? s.last_updated : oldest), null);
  const { statistics_freshness: freshness, statistics_absence_known, large_values_hint: largeValues } = evidencePresentation(snapshot.server.engine);
  const analyzed = freshness === "per-object" ? stalest : table.last_analyze;
  const knowsStats = statistics_absence_known || stats.length > 0 || table.last_analyze != null;
  // As with the size: a counter nobody read is named in the detail, and leaves nothing to add up.
  const counters = [table.inserts, table.updates, table.deletes];
  const known = counters.filter((counter) => counter != null);
  const writes = known.length === counters.length ? known.reduce((sum, counter) => sum + counter, 0) : null;
  // What the table is and holds. A fact turns amber only when a finding on this table says it needs attention.
  const facts: { label: string; why: string; warn?: boolean }[] = [];
  if (table.is_heap)
    facts.push({
      label: t("ui.table_header.no_clustered_index"),
      why: t("ui.table_header.no_clustered_index_why"),
      warn: tableSignalWarning(report, table, (f) => f.facts?.refine_role === "heap-table"),
    });
  if (!table.has_primary_key && table.kind !== "virtual")
    facts.push({
      label: t("ui.common.no_primary_key"),
      why: t("ui.table_header.no_primary_key_why"),
    });
  if (table.dead_rows)
    facts.push({
      label: t("ui.table_header.dead_rows", { n: table.dead_rows, count: count(table.dead_rows) }),
      why: t("ui.table_header.dead_rows_why"),
      warn: tableSignalWarning(report, table, (f) => f.facts?.cause === "dead-rows"),
    });
  const rank = { high: 3, medium: 2, low: 1 } as const;
  const sorted = [...findings].sort((a, b) => rank[b.severity] - rank[a.severity]);
  const shown = all ? sorted : sorted.slice(0, 1);

  return (
    <header className="td-head">
      <div className="td-title">
        <h2 title={tableLabel(table)}>
          <span className="td-schema">{table.schema}.</span>
          {table.name}
        </h2>
        {table.kind === "virtual" && <span className="tag">{t("ui.table_header.virtual")}</span>}
        {heading?.badge && <span className="tag">{heading.badge}</span>}
        <button type="button" className="btn ghost icon" title={t("ui.table_header.copy_name")} onClick={() => copyAndTell(tableLabel(table), t("ui.table_header.copied_name"))}>
          <Copy size={13} />
        </button>
        {facts.map((fact) => (
          <span key={fact.label} className={fact.warn ? "tag medium" : "tag"} title={fact.why}>
            {fact.label}
          </span>
        ))}
        <NativeSchemaTableTags report={report} table={table} sourceState={tableSourceState} />
      </div>
      <div className="td-facts">
        <Fact label={t("common.metric.rows")} value={count(table.rows)} />
        {heading?.counts}
        <Fact
          label={t("common.metric.size")}
          value={bytes(table.total_bytes ?? (total || null))}
          detail={
            data + index > 0 ? (
              <span className="td-split" title={t("ui.table_header.split", split)}>
                {total != null && (
                  <span className="td-split-bar">
                    <span className="d" style={{ width: `${(data / total) * 100}%` }} />
                    <span className="i" style={{ width: `${(index / total) * 100}%` }} />
                  </span>
                )}
                <span>{t("ui.table_header.split", split)}</span>
              </span>
            ) : null
          }
        />
        {averageRow != null && own != null && large != null && (
          <Fact
            label={t("ui.table_header.average_row")}
            value={bytes(averageRow)}
            warn={tableSignalWarning(report, table, (f) => f.facts?.cause === "large-rows")}
            detail={<span title={largeValues ? t(largeValues) : undefined}>{t("ui.table_header.large_values", { percent: percent(large / own) })}</span>}
          />
        )}
        {knowsStats && (
          <Fact
            label={t("ui.table_header.statistics")}
            value={analyzed ? ago(analyzed) : t("ui.table_header.no_update")}
            warn={tableSignalWarning(report, table, (f) => f.facts?.refine_role === "stale-stats")}
            detail={
              table.modifications_since_analyze
                ? t("ui.table_header.changes_since", { n: table.modifications_since_analyze, count: count(table.modifications_since_analyze) })
                : stats.length > 1
                  ? t("ui.table_header.oldest_of", { count: stats.length })
                  : null
            }
          />
        )}
        {table.seq_scans != null && (
          <Fact label={t("ui.table_header.full_scans")} value={count(table.seq_scans)} detail={table.index_scans != null ? t("ui.table_header.index_scans", { count: count(table.index_scans) }) : null} />
        )}
        {(writes == null ? known.length > 0 : writes > 0) && (
          <Fact label={t("ui.table_header.writes")} value={count(writes)} detail={t("ui.table_header.writes_split", { inserts: count(table.inserts), updates: count(table.updates), deletes: count(table.deletes) })} />
        )}
        <TableSignalFacts report={report} table={table} />
      </div>
      <NativeSchemaTableHeaderPanels report={report} table={table} sourceState={tableSourceState} />
      {findings.length > 0 && (
        <div className="td-findings">
          {shown.map((f, n) => (
            <div key={f.id} className="td-finding-row">
              <button type="button" className="td-finding" onClick={() => openFinding(f.id)} title={t("ui.table_header.open_finding")}>
                <span className={`sev ${f.severity}`} />
                <span className="t">{f.title}</span>
                <ChevronRight size={13} className="muted" />
              </button>
              {n === 0 && findings.length > 1 && (
                <button type="button" className="td-more" onClick={() => setAll((a) => !a)} aria-expanded={all}>
                  {all ? t("ui.table_header.fewer") : t("ui.common.more", { count: findings.length - 1 })}
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </header>
  );
}
