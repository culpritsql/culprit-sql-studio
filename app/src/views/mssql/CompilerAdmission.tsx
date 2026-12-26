import type { ActivityKey } from "../../gen/ActivityKey";
import type { CompilerAdmissionReport } from "../../gen/CompilerAdmissionReport";
import type { CompilerAdmissionSnapshot } from "./facts";
import { digits } from "../../lib/format";
import { t } from "../../lib/i18n";
import { nativeIdentityKey } from "../../lib/native-identity";
import { observationRows } from "../../lib/observation-rows";
import { NativeReference, NativeTime, NativeValue } from "../../components/NativeObservationFields";
import { ObservationList } from "../../components/ObservationList";
import { RequestCodeDetails } from "../../components/RequestCodeDetails";
import { ReadPeriod } from "../../components/ui/When";

type Entry = { kind: "waiter"; value: CompilerAdmissionReport["waiters"][number] }
  | { kind: "gateway"; value: CompilerAdmissionReport["gateways"][number] };

/** Original raw observations own the native actor and counters. The view never links a request to a gateway. */
export function CompilerAdmission({ evidence, report }: { evidence: CompilerAdmissionSnapshot; report: CompilerAdmissionReport }) {
  const rows = observationRows(evidence.observations, evidence.source, (row) => row.key ?? "");
  const entries: Entry[] = [
    ...report.waiters.map((value): Entry => ({ kind: "waiter", value })),
    ...report.gateways.map((value): Entry => ({ kind: "gateway", value })),
  ];
  return <ObservationList collapseEntries source={evidence.source} report={{ ...report, entries }}
    scope={t("ui.compiler_admission.scope")} entriesLabel={t("ui.compiler_admission.inspect")}
    time={evidence.context ? <ReadPeriod from={evidence.context.observed_from} until={evidence.context.observed_until} />
      : t("ui.compiler_admission.window_unknown")}
    renderEntry={(entry) => {
      const value = entry.value;
      const row = rows.get(value.observation_key);
      if (entry.kind === "waiter" && row?.body.kind === "engine" && row.body.data.engine === "mssql" && row.body.data.fact.kind === "compiler-waiter"
        && activityKey(entry.value.activity) === activityKey(row.body.data.fact.data.request.key)
        && row.body.data.fact.data.request.scope === "request-database" && row.body.data.fact.data.request.wait?.class === "compilation-admission") {
        const waiter = row.body.data.fact.data;
        const request = waiter.request;
        return <article className="operational-card" key={value.observation_key}>
          <h4>{value.title}</h4><p>{value.explanation}</p>
          <details><summary>{t("ui.memory_failures.investigation")}</summary>
            <p>{entry.value.investigation}</p><p>{entry.value.verify}</p>
            <dl>
              <NativeTime label={t("ui.memory_participants.observed_at_label")} at={waiter.observed_at} />
              <NativeValue label={t("ui.memory_participants.session")} value={<code>{request.key.session.id}</code>} />
              <NativeValue label={t("ui.memory_participants.generation")} value={<code>{request.key.session.generation}</code>} />
              <NativeValue label={t("ui.memory_participants.request")} value={request.key.request?.id} />
              <NativeValue label={t("ui.memory_participants.request_generation")} value={request.key.request?.generation} />
              <NativeValue label={t("ui.native_failures.database_context")} value={request.database} />
              <NativeValue label={t("ui.memory_participants.application")} value={request.client?.application} />
            </dl>
            {request.code && <RequestCodeDetails code={request.code} />}
          </details>
        </article>;
      }
      if (entry.kind === "gateway" && row?.body.kind === "counter-set"
        && nativeIdentityKey(entry.value.identity) === nativeIdentityKey(row.body.data.identity)) {
        const gateway = row.body.data;
        return <article className="operational-card" key={value.observation_key}>
          <h4>{value.title}</h4><p>{value.explanation}</p>
          <details><summary>{t("ui.memory_participants.native_properties")}</summary>
            <NativeReference identity={gateway.identity} />
            <dl>{gateway.counters.map((counter) => <NativeValue key={counter.key} label={counter.native_name}
              value={counter.unit.kind === "bytes" ? t("common.bytes.b", { n: digits(String(counter.value.value)) }) : digits(String(counter.value.value))} />)}</dl>
          </details>
        </article>;
      }
      return <div className="operational-card" key={value.observation_key}><p>{t("ui.memory_failures.missing_row")}</p></div>;
    }} />;
}

function activityKey(activity: ActivityKey): string {
  return JSON.stringify([activity.session.id, activity.session.generation, activity.request?.id ?? null,
    activity.request?.generation ?? null, activity.transaction]);
}
