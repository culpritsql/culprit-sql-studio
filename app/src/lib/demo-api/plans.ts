import type { Engine } from "../../gen/Engine";
import type { PlansApi } from "../api/plans";
import type { QueryProgress } from "../query-progress";
import { queryLookup } from "../report-workload";
import { parseDemoPlan } from "../demo/plan";
import { sameSamplePlan } from "../plan-samples";
import { t } from "../i18n";
import { can, refusal, waitingState } from "../engines";
import { desktopOnly, unsupported } from "./availability";
import { actualSample, liveSample, shareSample } from "./fixtures";
import { exportStem, samplePage } from "./sharing";
import type { DemoWorkspace } from "./workspace";

type PlanAccess = Pick<DemoWorkspace, "knownConnection" | "savedConnection" | "reportName" | "displayedReport">;

function replayProgress({ knownConnection, reportName }: PlanAccess, fallbackEngine: Engine): PlansApi["queryProgress"] {
  return async ({ name }, session, withPlan) => {
    const engine = knownConnection(name)?.engine ?? fallbackEngine;
    if (!can(engine, "sessions")) return Promise.reject(refusal(engine, "sessions"));
    const frames = (await actualSample())?.progress[engine] ?? [];
    const now = new Date().toISOString();
    const samples = await liveSample();
    const live = (samples?.[reportName(name)] ?? samples?.[engine])?.sessions.find((s) => s.id === session);
    // The captured progress frames replay for the session running a statement without waiting on another.
    if (live && live.state !== "idle" && !live.blocked_by && frames.length) {
      const frame = frames[Math.floor(Date.now() / 1500) % frames.length]!;
      // Per-step engines send the plan every time. Other engines only send it on request.
      return { ...frame, session, taken_at: now, plan: withPlan || can(engine, "operator_progress") ? frame.plan : null,
        current_work: frame.current_work ?? null, current_work_report: frame.current_work_report ?? null,
        session_context: frame.session_context ?? null, request_key: frame.request_key ?? null };
    }
    const idle: QueryProgress = {
      session, engine, taken_at: now, running: live?.state === "idle" ? false : null, state: live?.state ?? null, wait: null, wait_class: null, wait_ms: null, elapsed_ms: null, cpu_ms: null,
      logical_reads: null, rows_examined: null, statement: null, plan: null, nodes: [], estimate: null,
      hot_node: null, phase: null, phase_fraction: null, phase_basis: null, note: null, current_work: null, current_work_report: null,
      session_context: null, request_key: null,
    };
    if (live?.state === "active") {
      return { ...idle, running: true, state: waitingState(engine), statement: live.sql, wait: live.wait, wait_class: live.blocked_by ? "lock" : null, wait_ms: live.wait_ms, elapsed_ms: live.elapsed_ms, note: live.blocked_by ? t("ui.demo_api.waiting_for_lock", { session: live.blocked_by }) : null };
    }
    return idle;
  };
}

export function demoPlans(workspace: PlanAccess, fallbackEngine: Engine): PlansApi {
  const { knownConnection, savedConnection, reportName, displayedReport } = workspace;
  const findQuery = (name: string, reportId: string, queryId: string) =>
    queryLookup(displayedReport(name, reportId)?.snapshot.workload?.queries)(queryId);
  return {
    queryProgress: replayProgress(workspace, fallbackEngine),
    explain: unsupported,
    lastActualPlan: async (connection, queryId, _planId, reportId) => {
      const { name } = savedConnection(connection);
      knownConnection(name, "last_actual_plan");
      const query = findQuery(name, reportId, queryId);
      const plan = query && (await actualSample())?.last_actual[reportName(name)]?.[query.id];
      return (
        plan ??
        Promise.reject({ code: "not_found", message: t("ui.demo_api.plan_not_cached"), hint: t("ui.demo_api.plan_not_cached_hint") })
      );
    },
    queryPlan: async (connection, queryId, planId, reportId) => {
      const { name } = savedConnection(connection);
      const query = findQuery(name, reportId, queryId);
      const history = query?.plan_history;
      if (planId && history?.captured_plan_id === planId && history.captured_plan) return history.captured_plan;
      if (planId && history?.kind === "cache") return unsupported();
      return query?.plan ?? unsupported();
    },
    parsePlan: async (text) => {
      const plan = await parseDemoPlan(text);
      if (plan) return plan;
      return Promise.reject({
        code: "unsupported",
        message: t("ui.demo_api.json_plans_only"),
        hint: t("ui.demo_api.json_plans_only_hint"),
      });
    },
    diffPlans: async (a, b, _nameA, _nameB, _sources, signal) => {
      signal?.throwIfAborted();
      const sample = await shareSample();
      signal?.throwIfAborted();
      for (const c of sample?.compares ?? []) {
        if (sameSamplePlan(c.a, a) && sameSamplePlan(c.b, b)) return c.diff;
        if (sameSamplePlan(c.a, b) && sameSamplePlan(c.b, a)) return c.reverse;
      }
      return desktopOnly(t("ui.demo_api.compare_samples_only"));
    },
    exportPlan: async (plan, title, format, options) => {
      const sample = await shareSample();
      for (const c of sample?.compares ?? []) {
        const contents = sameSamplePlan(c.a, plan) ? c.plan_markdown[0] : sameSamplePlan(c.b, plan) ? c.plan_markdown[1] : null;
        if (contents && format === "markdown") {
          const stem = options.redact ? "plan" : exportStem(title);
          return { name: `${stem}.md`, contents, format };
        }
      }
      return desktopOnly(t("ui.demo_api.export_samples_only"));
    },
    exportDiff: async (a, b, nameA, nameB, format, options) => {
      const sample = await shareSample();
      const c = sample?.compares.find((x) => sameSamplePlan(x.a, a) && sameSamplePlan(x.b, b));
      if (!c) return desktopOnly(t("ui.demo_api.export_comparisons_only"));
      const stem = options.redact ? "compare" : exportStem(`compare-${nameA}-${nameB}`);
      return samplePage(c, stem, format) ?? desktopOnly(t("ui.demo_api.export_comparisons_only"));
    },
    exportQueryPlan: async (connection) => {
      savedConnection(connection);
      return desktopOnly(t("ui.demo_api.export_query_plan"));
    },
  };
}
