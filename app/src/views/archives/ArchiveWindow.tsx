import { Fragment } from "react";
import { ArchiveTelemetryPanels } from "../../components/ProviderEvidencePanels";
import { archivePanels } from "../engine-panels";
import type { InspectArtifacts } from "../../lib/archive-artifacts";
import { PlanView } from "../../components/PlanView";
import type { DerivedIncident } from "../../gen/DerivedIncident";
import type { Sha256Digest } from "../../gen/Sha256Digest";
import type { ListedStatements } from "../../gen/ListedStatements";
import type { LocalizedText } from "../../gen/LocalizedText";
import type { RankedAnswers } from "../../gen/RankedAnswers";
import type { WarehouseWindowReport } from "../../gen/WarehouseWindowReport";
import type { WindowPublishedFinding } from "../../gen/WindowPublishedFinding";
import type { WindowPublishedChange } from "../../gen/WindowPublishedChange";
import { ObservationList } from "../../components/ObservationList";
import { ChangesSummary } from "../../components/WhatChanged";
import { NativeValue, nativeTextPreview } from "../../components/NativeObservationFields";
import { answeredStatement, memberOfRing, moreInRing } from "../../lib/case-words";
import { count, duration } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import { ArchiveIncident } from "./ArchiveIncident";
import { ArchiveCase } from "./ArchiveCase";
import { TimedText } from "../../components/ui/When";
import { Happened, IncidentTime } from "../../components/IncidentTime";
const text = (value: string) => nativeTextPreview(value, 2000);
/** A reader of canonical window results. It never assembles a current Snapshot or authorizes stored fixes. */
export function ArchiveWindow({ value, onArtifacts }: { value: WarehouseWindowReport; onArtifacts?: InspectArtifacts }) {
  return <section aria-label={t("ui.window.title")}>
    <h3>{t("ui.window.title")}</h3>
    <p><TimedText message={key("window.cli.scope")} times={{ from: value.request.window.from, until: value.request.window.until, as_of: value.request.as_of }} /></p>
    {value.request.view === "published-answers" && <p className="muted">{t("ui.window.page_scope")}</p>}
    {value.qualifications.map((reason, index) => <p className="muted" key={index}>{text(reason)}</p>)}
    <Answers listed={value.answers} />
    {value.incidents.incidents.length > 0 || value.incidents.history.entries.length > 0 ?
      <ArchiveIncident value={{ report: value.incidents, analysis_limitations: value.incident_limitations }} onArtifacts={onArtifacts} /> : null}
    {value.published.map((analysis) => <section key={analysis.context.capture.capture.observation_id}>
      <h4>{text(analysis.context.description.display.connection_alias)}</h4>
      <p className="muted"><TimedText message={key("ui.archives.original_bounds")} times={{ from: analysis.context.description.observed_from, until: analysis.context.description.observed_until }} /></p>
      {analysis.limitations.map((reason, index) => <p className="muted" key={index}>{text(reason)}</p>)}
      <ObservationList source={t("ui.archives.published")} scope={t("ui.archives.original_scope")}
        report={{ title: t("ui.window.findings"), summary: t("window.reader.historical_guidance"), limitations: [], sources: [], entries: analysis.findings }}
        renderEntry={(row) => <Finding key={row.finding.finding.id} row={row} incidents={value.incidents.incidents} onArtifacts={onArtifacts} />} />
      <ObservationList source={t("ui.archives.published")} scope={t("ui.archives.original_scope")}
        report={{ title: t("ui.window.changes"), summary: t("ui.window.change_scope"), limitations: [], sources: [], entries: analysis.changes }}
        renderEntry={(row) => <Change key={row.change.change.id} row={row} onArtifacts={onArtifacts} />} />
    </section>)}
    {value.workload.kind === "not-requested" ? <p className="muted">{t("window.reader.workload_not_requested")}</p> : <>
      <h4>{t("ui.window.native_sections")}</h4><p className="muted">{t("ui.window.native_scope")}</p>
      {value.workload.analysis.sections.map((section) => <NativeSection key={section.analysis_id} section={section} />)}
    </>}
    <MachinesLeft said={value.telemetry?.machines ?? []} />
    {value.telemetry && <ArchiveTelemetryPanels telemetry={value.telemetry} panels={archivePanels()} />}
    {value.next && <p role="status">{t("window.reader.more")}</p>}
  </section>;
}

/** The engine words when each machine had the least left. Its own panel has every reading. */
function MachinesLeft({ said }: { said: LocalizedText[] }) {
  if (said.length === 0) return null;
  return <section className="operational-card">
    <h4>{t("ui.window.machines")}</h4>
    {said.map((sentence, index) => <p key={index}>{text(sentence.text)}</p>)}
  </section>;
}

/** The list comes ready from the archive's reader. Everything about each case follows further down. */
function Answers({ listed: { cases, worst } }: { listed: RankedAnswers }) {
  if (worst.length === 0) return null;
  return <section className="operational-card">
    <h4>{t("window.cli.answers", { n: cases, count: count(cases), shown: count(worst.length) })}</h4>
    <ol>{worst.map((answer) => <li key={`${answer.kind} ${answer.case_id}`}>
      <strong>{text(answer.title)}</strong>
      {answer.moments && <p><Happened moments={answer.moments} /></p>}
      {answer.headline && <p>{text(answer.headline)}</p>}
      {answer.statements && <Statements listed={answer.statements} />}
    </li>)}</ol>
  </section>;
}

/** The statement to look at first. Those who waited for each other stand together, because none of them is the one to blame. */
function Statements({ listed }: { listed: ListedStatements }) {
  if (listed.form === "first") {
    const { kind, sql } = listed.data;
    return sql ? <><p>{answeredStatement(kind)}</p><pre>{text(sql)}</pre></> : null;
  }
  const { first, more } = listed.data;
  return <>
    {first.map((member, index) => <Fragment key={index}>
      <p>{memberOfRing(member)}</p>
      {member.sql && <pre>{text(member.sql)}</pre>}
    </Fragment>)}
    {more > 0 && <p>{moreInRing(more)}</p>}
  </>;
}

function Finding({ row, incidents, onArtifacts }: { row: WindowPublishedFinding; incidents: DerivedIncident[]; onArtifacts?: InspectArtifacts }) {
  const original = row.finding, finding = original.finding;
  return <article className="operational-card">
    <h4>{text(finding.title)}</h4><p>{text(finding.summary)}</p>
    <p className="muted">{text(row.placement.qualification)}</p>
    <ArchiveCase answer={original.case} onArtifacts={onArtifacts} />
    <OneByOne told={finding.facts?.incidents ?? []} incidents={incidents} />
    {onArtifacts && original.inputs.length > 0 && <button type="button" className="btn" onClick={() => onArtifacts({ references: original.inputs, sql: null })}>{t("artifact.ui.open")}</button>}
    {original.unlinked_inputs != null && <p className="muted">{t("window.reader.unlinked_inputs", { n: original.unlinked_inputs, count: count(original.unlinked_inputs) })}</p>}
    {finding.fix && <><h5>{t("ui.archives.action")}</h5><p>{text(finding.fix.summary)}</p>{finding.fix.sql && <pre>{text(finding.fix.sql)}</pre>}</>}
    {finding.verify.length > 0 && <><h5>{t("ui.archives.verification")}</h5>{finding.verify.map((verify, index) => <p key={index}>{text(verify)}</p>)}</>}
  </article>;
}
/** What came back, each time as the incident that tells it. A page has only those of its own time. */
function OneByOne({ told, incidents }: { told: Sha256Digest[]; incidents: DerivedIncident[] }) {
  if (told.length === 0) return null;
  const here = incidents.filter(({ entry }) => told.includes(entry.episode_id));
  return <>
    <p>{t("ui.window.one_by_one", { n: told.length, count: count(told.length), shown: count(here.length) })}</p>
    <ul>{here.map(({ entry }) => <li key={entry.revision_id}><IncidentTime entry={entry} /> {text(entry.title)}</li>)}</ul>
  </>;
}

function Change({ row, onArtifacts }: { row: WindowPublishedChange; onArtifacts?: InspectArtifacts }) {
  const event = row.change.change;
  return <article className="operational-card"><h4>{text(event.title.text)}</h4>
    {event.detail && <p>{text(event.detail.text)}</p>}
    <p className="muted">{text(row.placement.qualification)}</p>
    {onArtifacts && row.change.inputs.length > 0 && <button type="button" className="btn" onClick={() => onArtifacts({ references: row.change.inputs, sql: null })}>{t("artifact.ui.open")}</button>}
    <dl><NativeValue label={t("ui.window.event_at")} value={text(event.at)} />
      <NativeValue label={t("ui.window.event_after")} value={event.after == null ? null : text(event.after)} />
      <NativeValue label={t("ui.window.event_until")} value={event.until == null ? null : text(event.until)} /></dl>
  </article>;
}
type EvaluatedWindow = Extract<WarehouseWindowReport["workload"], { kind: "evaluated" }>;
function NativeSection({ section }: { section: EvaluatedWindow["analysis"]["sections"][number] }) {
  const totals = section.analysis.runtime_totals, workload = section.analysis.workload;
  return <article className="operational-card">
    <p><TimedText message={key("window.cli.native_section")} times={{ from: section.observed.from, until: section.observed.until }} /></p>
    {totals && <dl><NativeValue label={t("common.metric.runs")} value={totals.executions} />
      <NativeValue label={t("ui.what_changed.queries")} value={totals.query_identities} />
      <NativeValue label={t("ui.what_changed.database_time")} value={totals.duration.kind === "complete" ? duration(totals.duration.total_ms) : null} /></dl>}
    <ObservationList source={t("ui.window.native_sections")} scope={t("ui.archives.original_scope")}
      report={{ title: t("ui.common.view.findings"), summary: t("ui.window.native_scope"), limitations: [], sources: [], entries: section.analysis.findings }}
      renderEntry={(finding) => <div key={finding.id}><h5>{text(finding.title)}</h5><p>{text(finding.summary)}</p></div>} />
    {section.comparison.changes && <>
      <ChangesSummary changes={section.comparison.changes} />
      <p>{text(section.comparison.changes.summary)}</p>
      <ObservationList source={t("ui.window.native_sections")} scope={t("ui.archives.original_scope")}
        report={{ title: t("ui.what_changed.queries"), summary: section.comparison.changes.summary, limitations: [], sources: [], entries: section.comparison.changes.queries }}
        renderEntry={(query) => <div key={query.query_id}><p>{text(query.headline)}</p>{query.reason && <p className="muted">{text(query.reason)}</p>}<pre>{text(query.text)}</pre></div>} />
    </>}
    {workload && <ObservationList source={t("ui.window.native_sections")} scope={t("ui.archives.original_scope")}
      report={{ title: t("ui.window.queries"), summary: t("ui.window.native_scope"), limitations: [], sources: [], entries: workload.queries }}
      renderEntry={(query) => <div key={query.id}>
        {/* The statement once: its readable start, then the complete retained text and plan on request. */}
        <p>{t("ui.window.query_cost", { runs: count(query.executions), mean: duration(query.mean_time_ms) })}</p>
        <details className="archive-sql"><summary><code>{nativeTextPreview(query.text, 160)}</code></summary><pre>{query.text}</pre>{query.plan && <PlanView plan={query.plan} query={query} />}</details>
      </div>} />}
  </article>;
}
