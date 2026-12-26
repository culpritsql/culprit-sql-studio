import type { ReactElement, ReactNode } from "react";
import type { GenericSection } from "../gen/GenericSection";
import type { JobEntryRow } from "../gen/JobEntryRow";
import type { JobsSection } from "../gen/JobsSection";
import type { Metric } from "../gen/Metric";
import type { Report } from "../gen/Report";
import type { ReportSection } from "../gen/ReportSection";
import type { SectionCell } from "../gen/SectionCell";
import type { SectionEntry } from "../gen/SectionEntry";
import type { SectionHeader } from "../gen/SectionHeader";
import type { SectionValue } from "../gen/SectionValue";
import type { SharedDetail } from "../gen/SharedDetail";
import { digits, findingMetric, metric } from "../lib/format";
import { t } from "../lib/i18n";
import { NativeValue, nativeTextPreview } from "./NativeObservationFields";
import { ObservationList } from "./ObservationList";
import { ReadPeriod } from "./ui/When";

const SECTION_TEXT_LIMIT = 1024;

/** Only the sections with a self-contained presentation belong here. The other typed panels
 * pair their own report with the associated snapshot evidence in the owning view. */
export function portableSections(report: Report, select: (section: ReportSection) => boolean = () => true): ReactElement[] {
  return report.sections.filter(select).map((section) => renderSection(report.snapshot.id, section)).filter((element) => element !== null);
}

function renderSection(scanId: string, section: ReportSection): ReactElement | null {
  const key = `${scanId}:${section.header.id}`;
  switch (section.kind) {
    case "generic":
      return <GenericSectionView key={key} section={section} />;
    case "jobs":
      return <JobsSectionView key={key} section={section} />;
    case "shared":
      return section.detail.kind === "maintenance_progress"
        ? <MaintenanceProgress key={key} header={section.header} report={section.detail.body} />
        : null;
    case "native":
    case "engine":
      return null;
  }
}

export function GenericSectionView({ section }: { section: GenericSection }) {
  const { body, header } = section;
  return <SectionFrame header={header} summary={body.summary?.text} entries={body.entries}
    renderEntry={(entry, index) => <Entry key={index} entry={entry} />}>
    <Values values={body.values} className="section-values" />
    {body.tables.map((table, index) => <table key={index}>
      <thead><tr>{table.columns.map(column => <th key={column.key} scope="col">{column.label.text}</th>)}</tr></thead>
      <tbody>{table.rows.map((row, rowIndex) => <tr key={rowIndex}>
        {table.columns.map(column => <td key={column.key}>{cellText(row[column.key])}</td>)}
      </tr>)}</tbody>
    </table>)}
    {body.prose.map((line, index) => <p key={index}>{line.text}</p>)}
  </SectionFrame>;
}

export function JobsSectionView({ section }: { section: JobsSection<JobEntryRow> }) {
  return <SectionFrame header={section.header} entries={section.rows} entriesLabel={t("ui.jobs.inspect")}
    renderEntry={row => <Entry key={`${row.source}:${row.observation_key}`} entry={row.entry}>
      {row.state != null && <p>{t("ui.jobs.execution.status", { status: row.state === "running" ? "progress" : row.state })}</p>}
      <dl>
        {row.occurred_at != null && <NativeValue label={t("view.jobs.metric.started_at")} value={row.occurred_at} />}
        <Metrics metrics={row.metrics} />
      </dl>
    </Entry>} />;
}

type MaintenanceProgressReport = Extract<SharedDetail, { kind: "maintenance_progress" }>["body"];

function MaintenanceProgress({ header, report }: { header: SectionHeader; report: MaintenanceProgressReport }) {
  return <SectionFrame header={header} summary={report.summary} limitations={report.limitations}
    time={<ReadPeriod from={report.context.observed_from} until={report.context.observed_until} />}
    entries={report.entries} renderEntry={row =>
      <article className="operational-card" key={row.observation_key}>
        <h4>{displayText(row.title)}</h4>
        <code>{row.command} · {displayText(row.phase)}</code>
        <p>{displayText(row.explanation)}</p>
        <dl><Metrics metrics={row.metrics} /></dl>
        <Investigation lines={[row.investigation, row.verify]} />
      </article>
    } />;
}

function SectionFrame<Row>({ header, summary, time, limitations = [], entries, entriesLabel, renderEntry, children }: {
  header: SectionHeader;
  summary?: string;
  time?: ReactNode;
  limitations?: string[];
  entries: Row[];
  entriesLabel?: string;
  renderEntry: (entry: Row, index: number) => ReactNode;
  children?: ReactNode;
}) {
  const reasons = header.unavailable_reasons.map(({ source, message }) =>
    header.sources.length > 1 ? t("view.counter_ratios.cli.metric", { label: source, value: message.text }) : message.text);
  return <ObservationList collapseEntries time={time} entriesLabel={entriesLabel} report={{
    title: header.title.text, summary: summary ?? "", sources: header.sources, entries,
    limitations: [
      ...(header.observed_rows != null ? [t("view.counter_ratios.cli.metric", { label: t("ui.replication.observed_rows"), value: digits(String(header.observed_rows)) })] : []),
      ...reasons, ...header.limitations.map(limit => limit.text), ...limitations,
    ],
  }} renderEntry={renderEntry}>
    {children}
  </ObservationList>;
}

function Entry({ entry, children }: { entry: SectionEntry; children?: ReactNode }) {
  return <article className="operational-card">
    <h4>{displayText(entry.title.text)}</h4>
    <p>{displayText(entry.explanation.text)}</p>
    <Values values={entry.values} />
    {children}
    <Investigation lines={[...entry.investigation, ...entry.verification].map(line => line.text)} />
  </article>;
}

function Investigation({ lines }: { lines: string[] }) {
  if (lines.length === 0) return null;
  return <details>
    <summary>{t("ui.memory_failures.investigation")}</summary>
    {lines.map((text, index) => <p key={index}>{text}</p>)}
  </details>;
}

function Metrics({ metrics }: { metrics: Metric[] }) {
  return <>{metrics.map((value, index) =>
    <NativeValue key={`${value.key}:${index}`} label={displayText(value.label)} value={displayText(findingMetric(value))} />)}</>;
}

function Values({ values, className }: { values: SectionValue[]; className?: string }) {
  if (values.length === 0) return null;
  return <dl className={className}>{values.map(value =>
    <NativeValue key={value.key} label={displayText(value.label.text)} value={cellText(value.cell)} />)}</dl>;
}

/** The same words as `SectionCell::shown` in Rust. */
function cellText(cell: SectionCell = { kind: "missing" }): string {
  switch (cell.kind) {
    case "missing": return t("ui.common.unknown");
    case "text": return displayText(cell.text.text);
    case "number": return metric(cell.value, cell.unit);
    case "counter": return digits(cell.value);
    case "code": return cell.code;
    case "time":
    case "local-time": return displayText(cell.at);
    case "name": return displayText(cell.value);
  }
}

function displayText(text: string) {
  return nativeTextPreview(text, SECTION_TEXT_LIMIT);
}
