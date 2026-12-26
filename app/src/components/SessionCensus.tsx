import type { SessionCensusClientGroup } from "../gen/SessionCensusClientGroup";
import type { SessionCensusEntry } from "../gen/SessionCensusEntry";
import type { SessionCensusField } from "../gen/SessionCensusField";
import type { SessionCensusReport } from "../gen/SessionCensusReport";
import { evidencePlace } from "../lib/evidence-place";
import { key, t } from "../lib/i18n";
import { activityPresentationKey } from "../lib/live-census";
import { NativeValue } from "./NativeObservationFields";
import { ObservationList } from "./ObservationList";
import { ReadPeriod, TimedText } from "./ui/When";
import { Id } from "./ui/Id";

/** Native identity, exact quantities and qualification come from the same shared Rust census. */
export function SessionCensus({ report }: { report: SessionCensusReport }) {
  return (
    <ObservationList
      collapseEntries
      source={report.native_source.source}
      report={report}
      scope={t("view.session_census.scope")}
      time={<><ReadPeriod from={report.context.observed_from} until={report.context.observed_until} /><br /><TimedText message={key("ui.memory_participants.observed_at")} times={{ at: report.observed_at }} /></>}
      renderEntry={renderEntry}
    >
      {[
        { id: "captured", groups: report.client_groups, sources: report.sources },
        { id: "recent", groups: report.recent_clients.groups, sources: [report.recent_clients.source] },
      ].map(({ id, groups, sources }) => (
        <ObservationList
          key={id}
          collapseEntries
          source={report.native_source.source}
          report={{ ...groups, sources }}
          scope={t("view.session_census.scope")}
          renderEntry={renderGroup}
        />
      ))}
    </ObservationList>
  );
}

function renderEntry(entry: SessionCensusEntry) {
  return (
    <article className="operational-card" key={activityPresentationKey(entry.activity)}>
      <h4>{entry.title}</h4>
      <p>{entry.state}</p>
      <dl>
        {entry.reference && <NativeValue label={t("ui.completed_spills.capture_reference")} value={<Id value={evidencePlace(entry.reference)} />} />}
        <Fields fields={entry.fields} />
      </dl>
    </article>
  );
}

function renderGroup(group: SessionCensusClientGroup) {
  return (
    <article className="operational-card" key={JSON.stringify(group.key)}>
      {group.limitations.map((limitation, index) => <p className="muted" key={index}>{limitation}</p>)}
      <dl><Fields fields={group.fields} /></dl>
    </article>
  );
}

function Fields({ fields }: { fields: SessionCensusField[] }) {
  return fields.map((field) => <NativeValue key={field.key} label={field.label} value={field.value} />);
}
