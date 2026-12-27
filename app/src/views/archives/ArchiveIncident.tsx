import type { InspectArtifacts } from "../../lib/archive-artifacts";
import type { WarehouseIncidentView } from "../../gen/WarehouseIncidentView";
import { IncidentHistory } from "../../components/IncidentHistory";
import { ObservationList } from "../../components/ObservationList";
import { nativeTextPreview } from "../../components/NativeObservationFields";
import { key, t } from "../../lib/i18n";
import { TimedText } from "../../components/ui/When";
import { ArchiveCase } from "./ArchiveCase";
import { ArchiveGaps } from "./ArchiveGaps";
type DerivedIncident = WarehouseIncidentView["report"]["incidents"][number];
type Interpretation = WarehouseIncidentView["report"]["interpretations"][number];
const text = (value: string) => nativeTextPreview(value, 2000);
export function ArchiveIncident({ value, onArtifacts }: { value: WarehouseIncidentView; onArtifacts?: InspectArtifacts }) {
  const { report } = value;
  return <section aria-label={t("ui.archives.incident")}>
    <p className="muted"><TimedText message={key("ui.archives.incident_scope")} times={{ from: report.from, until: report.until }} /></p>
    {!report.discovery_complete && <ArchiveGaps gaps={report.gaps} partial={t("ui.archives.partial")} />}
    {value.analysis_limitations.length > 0 && <details>
      <summary>{t("ui.memory_failures.limitations")}</summary>
      {value.analysis_limitations.map((limits, index) => <div key={index}>
        <p className="muted"><TimedText message={key("ui.archives.original_bounds")} times={{ from: limits.observed_from, until: limits.observed_until }} /></p>
        {limits.reasons.map((reason, position) => <p className="muted" key={position}>{text(reason)}</p>)}
      </div>)}
    </details>}
    {report.incidents.length === 0 && <p>{t("ui.archives.no_incidents")}</p>}
    <ObservationList source={t("ui.archives.published")} scope={t("ui.archives.original_scope")} report={{ title: t("ui.archives.incident"), summary: t("ui.archives.caller_limit"), limitations: [], sources: [], entries: report.incidents }} renderEntry={(incident) => <Incident key={`${incident.analysis_id}:${incident.entry.revision_id}`} incident={incident} interpretation={report.interpretations.find((shown) => shown.analysis_id === incident.analysis_id && shown.revision_id === incident.entry.revision_id)} onArtifacts={onArtifacts} />} />
    <details><summary>{t("ui.archives.history")}</summary><IncidentHistory report={report.history} /></details>
  </section>;
}
function Incident({ incident, interpretation, onArtifacts }: { incident: DerivedIncident; interpretation?: Interpretation; onArtifacts?: InspectArtifacts }) {
  return <article className="operational-card">
    <h3>{text(incident.entry.title)}</h3>{incident.case.headline && <p><strong>{text(incident.case.headline.text)}</strong></p>}<p>{text(incident.victim_summary)}</p><p className="muted">{text(incident.entry.scope_label)}</p><p>{text(incident.entry.phase)}</p>
    {interpretation && <p className="muted">{text(interpretation.explanation)}</p>}
    <ArchiveCase answer={incident.case} onArtifacts={onArtifacts} />
    {incident.case.claims.length === 0 && <><h4>{t("ui.archives.mechanism")}</h4><p>{t("ui.archives.mechanism_unknown")}</p></>}
    <h4>{t("ui.archives.action")}</h4><p>{text(incident.developer_action)}</p>
    <h4>{t("ui.archives.verification")}</h4><p>{text(incident.verification)}</p>
  </article>;
}
