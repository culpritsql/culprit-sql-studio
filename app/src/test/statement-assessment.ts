import type { Report } from "../gen/Report";
import type { StatementMetric } from "../gen/StatementMetric";
import type { SignalStatus } from "../gen/SignalStatus";

/** A synthetic assessment for the first query. Keep every other position distinct. */
export function assessFirstQuery(report: Report, details: StatementMetric[], lead: number | null = null, status: SignalStatus = "bad") {
  report.summary.workload_assessment = {
    per_day: null,
    statements: report.snapshot.workload!.queries.map((_, position) => ({
      share: 0, share_band: "low", runs_per_day: null,
      signals: position ? [] : details.map((detail, i) => ({ detail, status: i === lead ? status : "info" })),
      lead: position ? null : lead,
    })),
  };
}
