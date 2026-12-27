import { FileUp } from "lucide-react";
import type { IncidentHistoryReport } from "../gen/IncidentHistoryReport";
import type { IncidentHistoryEntry } from "../gen/IncidentHistoryEntry";
import { api } from "../lib/api";
import { contextPreview } from "../lib/context-preview";
import { digits } from "../lib/format";
import { t, useLanguage } from "../lib/i18n";
import { useArtifact } from "../lib/use-artifact";
import { Happened } from "./IncidentTime";
import { NativeValue } from "./NativeObservationFields";
import { ObservationList } from "./ObservationList";
import "./incident-import.css";

const text = (value: string) => contextPreview(value).text;
type OpenArtifact = (signal: AbortSignal) => Promise<IncidentHistoryReport | null>;
const openArtifact: OpenArtifact = async (signal) => (await api()).openIncidentHistory(signal);

/** An explicit selected artifact has its own owner and never enters current Health grades or session actions. */
export function IncidentHistoryImport({ open = openArtifact }: { open?: OpenArtifact }) {
  const language = useLanguage();
  return <IncidentHistorySelection key={language} open={open} />;
}

function IncidentHistorySelection({ open }: { open: OpenArtifact }) {
  const { artifact: report, busy, error, select } = useArtifact(open);
  // Out of the way at the foot of Health: a quiet action, its explanation on hover, and the artifact once chosen.
  return (
    <section className="incident-import" aria-label={t("view.incident_history.import.section")}>
      {report && <IncidentHistory report={report} />}
      {error && <p className="incident-import-error" role="alert">{text(error)}</p>}
      <button type="button" className="btn ghost small incident-import-open" title={t("view.incident_history.import.intro")} onClick={() => void select()} aria-busy={busy}>
        <FileUp size={13} aria-hidden /> {busy ? t("view.incident_history.import.replace") : t("view.incident_history.import.open")}
      </button>
    </section>
  );
}

export function IncidentHistory({ report }: { report: IncidentHistoryReport }) {
  return (
    <ObservationList
      report={report}
      source={t("view.incident_history.title")}
      scope={t("view.incident_history.selected_scope")}
      collapseEntries
      entriesLabel={t("view.incident_history.entries")}
      renderEntry={(entry) => (
        <IncidentRevision key={`${entry.controller_version}:${entry.episode_id}:${entry.revision}`} entry={entry} />
      )}
    />
  );
}
export function IncidentRevision({ entry }: { entry: IncidentHistoryEntry }) {
  const { moments } = entry;
  const recorded = <NativeValue label={t("view.incident_history.field.recorded")} value={text(entry.recorded_at)} />;
  return (
    <article className="operational-card">
      <h4>{text(entry.title)}</h4>
      <p>{text(entry.phase)}</p>
      <p className="muted">{text(entry.scope_label)}</p>
      {moments ? <p><Happened moments={moments} /></p> : <dl>
        <NativeValue label={t("view.incident_history.field.first")} value={text(entry.first_seen_at)} />
        <NativeValue label={t("view.incident_history.field.latest")} value={text(entry.last_seen_at)} />
        {recorded}
      </dl>}
      {entry.reasons.map((reason, index) => (
        <p key={index}>{text(reason)}</p>
      ))}
      <details>
        <summary>{t("view.incident_history.evidence.details")}</summary>
        <dl>
          {moments && <>
            <NativeValue label={t("view.incident_history.field.first_read")} value={text(entry.first_seen_at)} />
            <NativeValue label={t("view.incident_history.field.latest_read")} value={text(entry.last_seen_at)} />
            {recorded}
          </>}
          <NativeValue label={t("view.incident_history.field.episode")} value={text(entry.episode_id)} />
          <NativeValue
            label={t("view.incident_history.field.controller")}
            value={digits(String(entry.controller_version))}
          />
          <NativeValue label={t("view.incident_history.field.target")} value={text(entry.target_id)} />
          <NativeValue label={t("view.incident_history.field.scope")} value={text(entry.scope_id)} />
          <NativeValue label={t("view.incident_history.field.source")} value={text(entry.source)} />
          <NativeValue
            label={t("view.incident_history.field.recipe")}
            value={entry.followup_recipe == null ? null : text(entry.followup_recipe)}
          />
        </dl>
        {entry.evidence.map((evidence, index) => (
          <div key={index}>
            <p>
              {text(evidence.label)} · {text(evidence.availability)}
            </p>
            <code>{text(evidence.capture.capture.observation_id)}</code>
          </div>
        ))}
      </details>
      <p>{text(entry.next_step)}</p>
    </article>
  );
}
