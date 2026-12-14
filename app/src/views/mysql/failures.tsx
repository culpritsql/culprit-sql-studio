import type { NativeFailureViewEvidence } from "../../components/RetainedNativeFailures";
import type { EngineFact } from "../../gen/EngineFact";
import type { MysqlErrorLogObservation } from "../../gen/MysqlErrorLogObservation";
import type { NativeFailureBatch } from "../../gen/NativeFailureBatch";
import { t } from "../../lib/i18n";
import type { FailureReader } from "../failure-evidence";

function mysqlFailuresView(data: NativeFailureBatch<MysqlErrorLogObservation>): NativeFailureViewEvidence {
  return {
    source: data.source,
    observed_from: data.observed_from,
    observed_until: data.observed_until,
    resource: data.resource,
    fact: { engine: "mysql", fact: { kind: "error-log", data } },
  };
}

function MysqlMetadata({ row }: { row: MysqlErrorLogObservation }) {
  return <>
    <dl>
      <div><dt>{t("ui.native_failures.priority")}</dt><dd><code>{row.priority}</code></dd></div>
      <div><dt>{t("ui.native_failures.error_code")}</dt><dd><code>{row.error_code ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.subsystem")}</dt><dd><code>{row.subsystem ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.thread")}</dt><dd><code>{row.thread_id ?? t("ui.common.unknown")}</code></dd></div>
    </dl>
    <p className="muted">{t("ui.native_failures.thread_note")}</p>
  </>;
}

export const failures = Object.freeze<FailureReader>({
  fromFact: (fact: EngineFact) =>
    fact.engine === "mysql" && fact.fact.kind === "error-log" ? mysqlFailuresView(fact.fact.data) : null,
  row: (fact: EngineFact, position: number) => {
    if (fact.engine !== "mysql" || fact.fact.kind !== "error-log") return null;
    const row = fact.fact.data.observations.find((item) => item.position === position);
    if (!row) return null;
    return {
      eventTime: <p className="muted">{t("ui.native_failures.event_time")} <code>{row.logged_at}</code></p>,
      metadata: <MysqlMetadata row={row} />,
    };
  },
});
