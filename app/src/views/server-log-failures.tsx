import type { EngineFact } from "../gen/EngineFact";
import type { LogFailure } from "../gen/LogFailure";
import type { NativeFailureBatch } from "../gen/NativeFailureBatch";
import { t } from "../lib/i18n";
import { whySqlIsMissing } from "../lib/missing-sql";
import type { FailureReader } from "./failure-evidence";

function LogMetadata({ row }: { row: LogFailure<unknown> }) {
  return <>
    <dl>
      <div><dt>{t("ui.native_failures.sql_state")}</dt><dd><code>{row.sql_state}</code></dd></div>
      <div><dt>{t("ui.native_failures.severity")}</dt><dd><code>{row.severity ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.database_context")}</dt><dd><code>{row.database ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("native_events.field.application")}</dt><dd><code>{row.client.application ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("native_events.field.user")}</dt><dd><code>{row.client.user ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("native_events.field.host")}</dt><dd><code>{row.client.host ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.process_id")}</dt><dd><code>{row.process_id ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.session_id")}</dt><dd><code>{row.session_id ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.session_start")}</dt><dd><code>{row.session_start ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.session_line")}</dt><dd><code>{row.session_line_number ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.query_id")}</dt><dd><code>{row.query_id ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.backend_type")}</dt><dd><code>{row.backend_type ?? t("ui.common.unknown")}</code></dd></div>
    </dl>
    <p className="muted">{t("ui.native_failures.log_context_note")}</p>
    {row.statement.state === "available" && <details>
      <summary>{t("ui.native_failures.reported_statement")}</summary>
      <pre className="mono" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: "18rem", overflow: "auto" }}>{row.statement.text}</pre>
    </details>}
    {row.statement.state === "unavailable" && <p className="muted">{whySqlIsMissing(row.statement.reason)}</p>}
  </>;
}

/** The failures in the log of a server that writes it as PostgreSQL does. `logOf` finds the engine's own fact. */
export function serverLogFailures(logOf: (fact: EngineFact) => NativeFailureBatch<LogFailure<unknown>> | null): FailureReader {
  return Object.freeze<FailureReader>({
    fromFact: (fact: EngineFact) => {
      const log = logOf(fact);
      return log && { source: log.source, observed_from: log.observed_from, observed_until: log.observed_until, resource: log.resource, fact };
    },
    row: (fact: EngineFact, position: number) => {
      const row = logOf(fact)?.observations.find((item) => item.position === position);
      if (!row) return null;
      return {
        eventTime: <p className="muted">{row.timestamp_utc ? t("ui.native_failures.event_time") : t("ui.native_failures.local_event_time")} <code>{row.timestamp_utc ?? row.timestamp}</code></p>,
        metadata: <LogMetadata row={row} />,
      };
    },
  });
}
