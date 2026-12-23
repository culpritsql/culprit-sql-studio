import type { ReadQueryMetrics } from "../gen/ReadQueryMetrics";
import type { SourceConnectionExplanation } from "../gen/SourceConnectionExplanation";
import type { SourceNativeIntervalExplanation } from "../gen/SourceNativeIntervalExplanation";
import type { StatementTiming } from "../gen/StatementTiming";
import { digits, duration } from "../lib/format";
import { t } from "../lib/i18n";
/** Shared numerical leaves only. Each caller retains its own current or historical scope. */
export function ConnectionWorkDetails({ report }: { report: SourceConnectionExplanation }) {
  return (
    <details>
      <summary>{report.summary}</summary>
      {report.observations.map((text, index) => (
        <p key={index}>{text}</p>
      ))}
      {report.limitations.map((text, index) => (
        <p className="muted" key={index}>
          {text}
        </p>
      ))}
    </details>
  );
}
export function NativeReadDetails({ report }: { report: SourceNativeIntervalExplanation }) {
  return (
    <details>
      <summary>{report.summary}</summary>
      {report.measurements.map((text, index) => (
        <p key={index}>{text}</p>
      ))}
      {report.limitations.map((text, index) => (
        <p className="muted" key={index}>
          {text}
        </p>
      ))}
    </details>
  );
}
/** A statement that finished without a row has nothing to add to the time that is already shown. */
function slowest({ first_row_ms: first, last_row_ms: last }: StatementTiming) {
  if (first === null) {
    return last === null ? t("view.source_overhead.cli.slowest_without_rows") : null;
  }
  return last === null
    ? t("view.source_overhead.cli.slowest_unfinished", { first: duration(first) })
    : t("view.source_overhead.cli.slowest", { first: duration(first), last: duration(last) });
}
export function ReadTemplateValues({ templates, order }: { templates: readonly ReadQueryMetrics[]; order: number[] }) {
  return (
    <>
      {order.map((index) => {
        const metric = templates[index];
        return (
          metric && (
            <div key={metric.template_id} style={{ overflowWrap: "anywhere" }}>
              <p>
                {t("view.source_overhead.cli.template", {
                  id: metric.template_id,
                  elapsed: duration(metric.client_elapsed_ms),
                  completed: digits(String(metric.completed_tasks)),
                  failures: digits(String(metric.failures)),
                })}
              </p>
              <p>
                {t("view.source_overhead.cli.values", {
                  rows: digits(metric.rows_decoded),
                  bytes: digits(metric.charged_value_bytes),
                  timeouts: digits(String(metric.timeouts)),
                  cancellations: digits(String(metric.cancellations)),
                  unconfirmed: digits(String(metric.unconfirmed_cancellations)),
                })}
              </p>
              {metric.slowest && <p>{slowest(metric.slowest)}</p>}
            </div>
          )
        );
      })}
    </>
  );
}
