import { ArrowDown, ArrowUpDown, ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import { Menu, MenuItem } from "../../components/ui/Menu";
import { oneLine } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import { queryLabelParts } from "../../lib/query-label";
import type { Figures, Honest } from "../../lib/rates";
import type { QueryStat } from "../../lib/report-workload";
import { type ResourceMeasure, resourceLabel, runsFigure, runsNote } from "../query-measurements";

export type SortKey = "share" | "runs" | "avg" | "max" | "rows" | "reads" | ResourceMeasure;
export type ColumnKey = "runs" | "avg" | "max" | "rows" | "reads";

/** A measure column's heading: one short word, its full name in the tooltip. */
const MEASURE_HEADING = {
  cpu: key("ui.queries.col.cpu"),
  bytes_read: key("ui.queries.col.bytes_read"),
  memory: key("ui.queries.col.memory"),
  p95: key("ui.queries.col.p95"),
};

/** `optional` columns step aside on narrow panes (container queries) before the table would scroll sideways. */
export const COLUMNS: { key: ColumnKey; optional?: boolean }[] = [
  { key: "runs" },
  { key: "avg" },
  { key: "max", optional: true },
  { key: "rows", optional: true },
  { key: "reads", optional: true },
];

/** A header that sorts by its column, largest first: one button, its arrow showing which column orders the table. */
export function SortHeader({
  field,
  selected,
  onSort,
  label,
  title,
  optional,
  children,
}: {
  field: SortKey;
  selected: SortKey;
  onSort: (field: SortKey) => void;
  label: string;
  title?: string;
  optional?: boolean;
  /** Anything beside the button in the header (a measure chooser). */
  children?: ReactNode;
}) {
  const active = selected === field;
  return (
    <th
      scope="col"
      aria-sort={active ? "descending" : undefined}
      className={`queries-sortable ${field === "share" ? "" : "r"} ${active ? "sorted" : ""} ${optional ? "col-optional" : ""}`}
    >
      <span className="queries-sort">
        <button type="button" onClick={() => onSort(field)} title={title}>
          <span>{label}</span>
          {active ? <ArrowDown size={12} aria-hidden /> : <ArrowUpDown size={12} aria-hidden />}
        </button>
        {children}
      </span>
    </th>
  );
}

/** A column heading reflects the native measurements present in this workload. */
export function columnLabel(key: ColumnKey, storageEntries: boolean, runsHeader: string): string {
  switch (key) {
    case "runs":
      return runsHeader;
    case "avg":
      return t("ui.queries.col.avg");
    case "max":
      return t("ui.queries.col.max");
    case "rows":
      return t("ui.queries.col.rows");
    case "reads":
      return storageEntries ? t("ui.queries.col.entries") : t("ui.queries.col.reads");
  }
}

export function columnTitle(key: ColumnKey, storageEntries: boolean, rates: Honest): string | undefined {
  if (key === "reads" && storageEntries) return t("ui.queries.col.entries_title");
  if (key === "runs" && !rates.perDay) return t("ui.queries.col.runs_title", { suffix: rates.suffix });
  return undefined;
}

/**
 * One unit per column: the header says runs a day or runs in the window, and a row counted another way (a burst, the
 * latest interval only, a daily rate under a total) carries a mark whose tooltip says how it was counted.
 */
export function RunsCell({ f, perDay }: { f: Figures; perDay: boolean }) {
  const note = runsNote(f, perDay);
  if (!note) return <span title={f.said ?? (f.over ? t("ui.common.over", { over: f.over }) : undefined)}>{runsFigure(f)}</span>;
  return (
    <span title={note}>
      {runsFigure(f)}
      <span className="queries-runs-flag" role="img" aria-label={note}>
        *
      </span>
    </span>
  );
}

/** Verb, table and key predicate on one line ("SELECT orders · customer_id = @P1"); the statement on hover. */
export function QueryCell({ q }: { q: QueryStat }) {
  const s = queryLabelParts(q);
  const text = oneLine(q.text);
  if (!s) return <span className="qsum" title={text}>{text}</span>;
  const subject = s.target ?? s.rest;
  return (
    <span className="qsum" title={text}>
      <b>{s.verb}</b>
      {subject && <span className={s.target ? "qsum-table" : "qsum-rest"}>{subject}</span>}
      {s.predicate && <span className="qsum-pred">{s.predicate}</span>}
    </span>
  );
}

/** The measure column's header: sorts by the shown measure; the chevron picks another. */
export function MeasureHeader({
  measure,
  measures,
  selected,
  onSort,
  onChoose,
}: {
  measure: ResourceMeasure;
  measures: ResourceMeasure[];
  selected: SortKey;
  onSort: (field: SortKey) => void;
  onChoose: (measure: ResourceMeasure) => void;
}) {
  return (
    <SortHeader field={measure} selected={selected} onSort={onSort} label={t(MEASURE_HEADING[measure])} title={resourceLabel(measure)}>
      {measures.length > 1 && (
        <Menu
          label={t("ui.queries.choose_measure")}
          title={t("ui.queries.choose_measure")}
          trigger={<ChevronDown size={12} />}
          triggerClassName="queries-measure-choose"
          className="queries-measure-menu"
          align="end"
        >
          {measures.map((item) => (
            <MenuItem key={item} checked={item === measure} onSelect={() => onChoose(item)}>
              {resourceLabel(item)}
            </MenuItem>
          ))}
        </Menu>
      )}
    </SortHeader>
  );
}
