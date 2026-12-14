import type { NativeFailureViewEvidence } from "../../components/RetainedNativeFailures";
import type { EngineFact } from "../../gen/EngineFact";
import type { MssqlExtendedEventObservation } from "../../gen/MssqlExtendedEventObservation";
import type { NativeFailureBatch } from "../../gen/NativeFailureBatch";
import { contextPreview } from "../../lib/context-preview";
import { digits } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { FailureReader } from "../failure-evidence";

function extendedEventsView(data: NativeFailureBatch<MssqlExtendedEventObservation>): NativeFailureViewEvidence {
  return {
    source: data.source,
    observed_from: data.observed_from,
    observed_until: data.observed_until,
    resource: data.resource,
    fact: { engine: "mssql", fact: { kind: "extended-events", data } },
  };
}

function MssqlMetadata({ row }: { row: MssqlExtendedEventObservation }) {
  const text = (value: string | null) => value === null ? t("ui.common.unknown") : contextPreview(value).text;
  return <>
    <dl>
      <div><dt>{t("ui.native_failures.database_context")}</dt><dd>{text(row.database ?? row.database_id)}</dd></div>
      <div><dt>{t("ui.native_failures.session_id")}</dt><dd>{text(row.session_id)}</dd></div>
      <div><dt>{t("native_events.field.request")}</dt><dd>{text(row.request_id)}</dd></div>
      <div><dt>{t("native_events.field.application")}</dt><dd>{text(row.client?.application ?? null)}</dd></div>
      <div><dt>{t("native_events.field.user")}</dt><dd>{text(row.client?.user ?? null)}</dd></div>
      <div><dt>{t("native_events.field.host")}</dt><dd>{text(row.client?.host ?? null)}</dd></div>
      {row.kind.event === "error-reported" && <><div><dt>{t("ui.native_failures.error_code")}</dt><dd>{digits(String(row.kind.number))}</dd></div><div><dt>{t("ui.native_failures.severity")}</dt><dd>{digits(String(row.kind.severity))}</dd></div></>}
    </dl>
    <p className="muted">{t("native_events.context")}</p>
    {row.statement.state === "available" && <details><summary>{t("native_events.statement")}</summary><pre className="mono" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: "18rem", overflow: "auto" }}>{row.statement.text}</pre></details>}
  </>;
}

export const failures = Object.freeze<FailureReader>({
  fromFact: (fact: EngineFact) =>
    fact.engine === "mssql" && fact.fact.kind === "extended-events" ? extendedEventsView(fact.fact.data) : null,
  row: (fact: EngineFact, position: number) => {
    if (fact.engine !== "mssql" || fact.fact.kind !== "extended-events") return null;
    const row = fact.fact.data.observations.find((item) => item.position === position);
    if (!row) return null;
    return {
      eventTime: <p className="muted">{row.timestamp_utc ? t("ui.native_failures.event_time") : t("ui.native_failures.local_event_time")} <code>{contextPreview(row.timestamp_utc ?? row.timestamp ?? t("ui.common.unknown")).text}</code></p>,
      metadata: <MssqlMetadata row={row} />,
    };
  },
});
