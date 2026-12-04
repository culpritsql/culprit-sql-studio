import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import { bytes, count, duration, percent } from "../../lib/format";
import { t } from "../../lib/i18n";
import { CLICKHOUSE_OBSERVATION_SOURCES as sources } from "./observation-sources";

type Text = { text: string };
type Cell = { kind: "text"; text: Text } | { kind: "number"; value: number | null; unit: string };
type Value = { key: string; label: Text; cell: Cell };
type Column = Pick<Value, "key" | "label">;
type Table = { columns: Column[]; rows: Record<string, Cell>[] };
type Entry = { title: Text; explanation: Text; values: Value[]; investigation: Text[]; verification: Text[] };
export type ClickHouseSection = {
  header: {
    id: string;
    title: Text;
    provenance: { engine: string; scan_id?: string; taken_at: string };
    status: string;
    sources: { source: string; state: string | null }[];
    observed_rows: number | null;
    unavailable_reasons: { source: string; message: Text }[];
    limitations: Text[];
  };
  body: { summary: Text | null; values: Value[]; entries: Entry[]; tables: Table[]; prose: Text[] };
};

// The assembled section bindings and the compatibility DTOs can ship independently.
type SectionCarrier = { sections?: readonly ClickHouseSection[] | null };

const sourceNames = new Set<string>(Object.values(sources));

export function clickhouseSections(value: object, scanId?: string): ClickHouseSection[] {
  const sections = (value as SectionCarrier).sections;
  if (!Array.isArray(sections)) return [];
  return sections.filter(section =>
    section?.header?.provenance?.engine === "clickhouse" &&
    (scanId === undefined || section.header.provenance.scan_id === scanId) &&
    section.header.sources.some(({ source }: { source: string }) => sourceNames.has(source)),
  );
}

export function remainingObservations(rows: ClickHouseObservation[], sections: ClickHouseSection[]): ClickHouseObservation[] {
  const claimed = new Set(sections.flatMap(section => section.header.sources.map(source => source.source)));
  return rows.filter(row => !claimed.has(sources[row.kind]));
}

function display(cell: Cell): string {
  if (cell.kind === "text") return cell.text.text;
  if (cell.value == null) return "—";
  switch (cell.unit) {
    case "bytes": return bytes(cell.value);
    case "ms": return duration(cell.value);
    case "ratio": return percent(cell.value);
    default: return count(cell.value);
  }
}

function Values({ values }: { values: Value[] }) {
  if (!values.length) return null;
  return <dl className="obs-fields">
    {values.map(({ key, label, cell }) => <div key={key}><dt>{label.text}</dt><dd>{display(cell)}</dd></div>)}
  </dl>;
}

export function ClickHouseSections({ sections }: { sections: ClickHouseSection[] }) {
  return sections.map(({ header, body }) => (
    <details className="operational-card ch-section" key={JSON.stringify([header.id, header.provenance.scan_id, header.provenance.taken_at])}>
      <summary>{header.title.text}{header.observed_rows != null && <> · {count(header.observed_rows)}</>}</summary>
      {header.sources.map(({ source, state }) => <p key={source} className="muted">
        <code>{source}</code>{state && <> · {t(`ui.replication.source.${state.replaceAll("-", "_")}`)}</>}
      </p>)}
      {header.unavailable_reasons.map(({ source, message }) => <p key={source}>{message.text}</p>)}
      {header.limitations.map((text, i) => <p key={i} className="muted">{text.text}</p>)}
      {body.summary && <p>{body.summary.text}</p>}
      <Values values={body.values} />
      {body.entries.map((entry, i) => <details key={i}>
        <summary>{entry.title.text}</summary><p>{entry.explanation.text}</p>
        <Values values={entry.values} />
        {entry.investigation.map((text, j) => <p key={j}>{text.text}</p>)}
        {entry.verification.map((text, j) => <p key={j}>{text.text}</p>)}
      </details>)}
      {body.tables.map((table, i) => <table key={i}>
        <thead><tr>{table.columns.map(column => <th key={column.key} scope="col">{column.label.text}</th>)}</tr></thead>
        <tbody>{table.rows.map((row, j) => <tr key={j}>
          {table.columns.map(column => <td key={column.key}>{row[column.key] ? display(row[column.key]!) : "—"}</td>)}
        </tr>)}</tbody>
      </table>)}
      {body.prose.map((text, i) => <p key={i}>{text.text}</p>)}
    </details>
  ));
}
