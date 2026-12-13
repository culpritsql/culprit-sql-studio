import type { ReactElement, ReactNode } from "react";
import type { GenericSection } from "../gen/GenericSection";
import type { JobEntryRow } from "../gen/JobEntryRow";
import type { JobsSection } from "../gen/JobsSection";
import type { Report } from "../gen/Report";
import type { ReportSection } from "../gen/ReportSection";
import type { SectionCell } from "../gen/SectionCell";
import type { SectionEntry } from "../gen/SectionEntry";
import type { SectionHeader } from "../gen/SectionHeader";
import type { SectionValue } from "../gen/SectionValue";
import { digits, findingMetric, metric } from "../lib/format";
import { t } from "../lib/i18n";
import { NativeValue, nativeTextPreview } from "./NativeObservationFields";
import { ObservationList } from "./ObservationList";

const SECTION_TEXT_LIMIT = 1024;

export function ReportSections({ report }: { report: Report }) {
  return <>{report.sections.map((section) => renderSection(report.snapshot.id, section))}</>;
}

function renderSection(scanId: string, section: ReportSection): ReactElement | null {
  const key = `${scanId}:${section.header.id}`;
  switch (section.kind) {
    case "generic":
      return <GenericSectionView key={key} section={section} />;
    case "jobs":
      return <JobsSectionView key={key} section={section} />;
    case "shared":
    case "native":
      return null;
  }
}

export function GenericSectionView({ section }: { section: GenericSection }) {
  const { body, header } = section;
  return <SectionFrame header={header} summary={body.summary?.text} entries={body.entries}
    renderEntry={(entry, index) => <Entry key={index} entry={entry} />}>
    <Values values={body.values} />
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
        {row.metrics.map((value, index) =>
          <NativeValue key={`${value.key}:${index}`} label={value.label} value={displayText(findingMetric(value))} />)}
      </dl>
    </Entry>} />;
}

function SectionFrame<Row>({ header, summary, entries, entriesLabel, renderEntry, children }: {
  header: SectionHeader;
  summary?: string;
  entries: Row[];
  entriesLabel?: string;
  renderEntry: (entry: Row, index: number) => ReactNode;
  children?: ReactNode;
}) {
  const reasons = header.unavailable_reasons.map(({ source, message }) =>
    header.sources.length > 1 ? t("view.counter_ratios.cli.metric", { label: source, value: message.text }) : message.text);
  return <ObservationList collapseEntries entriesLabel={entriesLabel} report={{
    title: header.title.text, summary: summary ?? "", sources: header.sources, entries,
    limitations: [...reasons, ...header.limitations.map(limit => limit.text)],
  }} renderEntry={renderEntry}>
    {header.observed_rows != null &&
      <p className="muted">{t("view.counter_ratios.cli.metric", {
        label: t("ui.replication.observed_rows"), value: digits(String(header.observed_rows)),
      })}</p>}
    {children}
  </ObservationList>;
}

function Entry({ entry, children }: { entry: SectionEntry; children?: ReactNode }) {
  return <article className="operational-card">
    <h4>{displayText(entry.title.text)}</h4>
    <p>{displayText(entry.explanation.text)}</p>
    <Values values={entry.values} />
    {children}
    {(entry.investigation.length > 0 || entry.verification.length > 0) && <details>
      <summary>{t("ui.memory_failures.investigation")}</summary>
      {[...entry.investigation, ...entry.verification].map((line, index) => <p key={index}>{line.text}</p>)}
    </details>}
  </article>;
}

function Values({ values }: { values: SectionValue[] }) {
  if (values.length === 0) return null;
  return <dl>{values.map(value =>
    <NativeValue key={value.key} label={displayText(value.label.text)} value={cellText(value.cell)} />)}</dl>;
}

function cellText(cell: SectionCell | undefined) {
  if (cell?.kind === "text") return displayText(cell.text.text);
  return cell?.value != null ? metric(cell.value, cell.unit) : t("ui.common.unknown");
}


function displayText(text: string) {
  return nativeTextPreview(text, SECTION_TEXT_LIMIT);
}
