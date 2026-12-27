import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";
import type { ExplainMode } from "../../gen/ExplainMode";
import type { ExportFile } from "../../gen/ExportFile";
import type { ExportFormat } from "../../gen/ExportFormat";
import type { ExportOptions } from "../../gen/ExportOptions";
import type { Plan } from "../../gen/Plan";
import type { QueryProgress } from "../query-progress";
import type { PlanDiff } from "../../gen/PlanDiff";
import type { Invoke } from "../owned-requests";
import type { PlanSource } from "../plans";

export interface PlansApi {
  explain(connection: SavedConnectionTarget, sql: string, mode: ExplainMode, askedFor?: boolean): Promise<Plan>;
  queryPlan(connection: SavedConnectionTarget, queryId: string, planId: string | null, reportId: string, askedFor?: boolean): Promise<Plan>;
  /** The actual plan of the query's last run as the engine kept it (SQL Server 2019+); never runs the query. */
  lastActualPlan(connection: SavedConnectionTarget, queryId: string, planId: string | null, reportId: string, askedFor?: boolean): Promise<Plan>;
  /** How far along a session's running statement is; `withPlan` asks for the plan too. */
  queryProgress(connection: SavedConnectionTarget, session: string, withPlan: boolean): Promise<QueryProgress>;
  parsePlan(text: string): Promise<Plan>;
  /** Each side can supply the report and query that recorded it for statistics-backed scenarios. */
  diffPlans(a: Plan, b: Plan, nameA: string, nameB: string, sources?: [PlanSource | null, PlanSource | null] | null, signal?: AbortSignal): Promise<PlanDiff>;
  exportPlan(plan: Plan, title: string, format: ExportFormat, options: ExportOptions): Promise<ExportFile>;
  exportDiff(a: Plan, b: Plan, nameA: string, nameB: string, format: ExportFormat, options: ExportOptions, sources?: [PlanSource | null, PlanSource | null] | null): Promise<ExportFile>;
  /** A plan of a query from the latest scan, with its original text when the engine keeps it (.sqlplan). */
  exportQueryPlan(connection: SavedConnectionTarget, reportId: string, queryId: string, planId: string | null, format: ExportFormat, options: ExportOptions): Promise<ExportFile>;
}

export function desktopPlans(invoke: Invoke): PlansApi {
  return {
    explain: (connection, sql, mode, askedFor) => invoke("explain", { target: savedConnectionTarget(connection), sql, mode, askedFor }),
    queryPlan: (connection, queryId, planId, reportId, askedFor) =>
      invoke("query_plan", { target: savedConnectionTarget(connection), queryId, planId, reportId, askedFor }),
    lastActualPlan: (connection, queryId, planId, reportId, askedFor) =>
      invoke("last_actual_plan", { target: savedConnectionTarget(connection), queryId, planId, reportId, askedFor }),
    queryProgress: (connection, session, withPlan) => invoke("query_progress", { target: savedConnectionTarget(connection), session, withPlan }),
    parsePlan: (text) => invoke("parse_plan", { text }),
    diffPlans: async (a, b, nameA, nameB, sources, signal) => {
      signal?.throwIfAborted();
      const diff = await invoke<PlanDiff>("diff_plans", { a: { ...a, raw: null }, b: { ...b, raw: null }, nameA, nameB, sources: sources ?? null });
      signal?.throwIfAborted();
      return diff;
    },
    exportPlan: (plan, title, format, options) => invoke("export_plan", { plan: format === "native" ? plan : { ...plan, raw: null }, title, format, options }),
    exportDiff: (a, b, nameA, nameB, format, options, sources) =>
      invoke("export_diff", { request: { a: { ...a, raw: null }, b: { ...b, raw: null }, nameA, nameB, format, options, sources: sources ?? null } }),
    exportQueryPlan: (connection, reportId, queryId, planId, format, options) =>
      invoke("export_query_plan", { target: savedConnectionTarget(connection), reportId, queryId, planId, format, options }),
  };
}
