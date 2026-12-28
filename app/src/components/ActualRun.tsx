import { Activity, Check, Copy, History, Play } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { QueryStat } from "../lib/report-workload";
import type { Engine } from "../gen/Engine";
import type { Plan } from "../gen/Plan";
import { api, operationError } from "../lib/api";
import { OpenQueryInEditor } from "./OpenQueryInEditor";
import { evidencePresentation, serverName } from "../lib/engines";
import { t, useLanguage } from "../lib/i18n";
import { tx } from "../lib/message-parts";
import { currentReport, shownConnection, useStore } from "../lib/store";
import { NativeErrorDetail } from "./NativeErrorDetail";
import { takePlanRead } from "../lib/query-plan-reads";
import { LatestRequest } from "../lib/requests";
import { useResource, type Failure } from "../lib/use-resource";
import { PlanHead, type PlanLook } from "@culpritsql/plan-viewer";
import { PlanSurface } from "./PlanSurface";
import { copyAndTell } from "../lib/clipboard";
import { measurementOrigin } from "../lib/measurement";
import { tabListKeys } from "../lib/keys";

export type PlanSource = "plan" | "actual";

const TURN_ON = "ALTER DATABASE SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS = ON;";


/** "Estimated" (what the optimizer planned) or "Last run" (what actually happened). */
export function PlanSourceToggle({ value, onChange }: { value: PlanSource; onChange: (v: PlanSource) => void }) {
  return (
    <span className="seg" role="tablist" aria-label={t("ui.actual_run.which_plan")} onKeyDown={tabListKeys}>
      <button type="button" role="tab" aria-selected={value === "plan"} tabIndex={value === "plan" ? 0 : -1} className={value === "plan" ? "on" : ""} onClick={() => onChange("plan")} title={t("ui.actual_run.estimated_hint")}>
        {t("ui.actual_run.estimated")}
      </button>
      <button type="button" role="tab" aria-selected={value === "actual"} tabIndex={value === "actual" ? 0 : -1} className={value === "actual" ? "on" : ""} onClick={() => onChange("actual")} title={t("ui.actual_run.last_run_hint")}>
        <History size={12} /> {t("ui.common.last_run")}
      </button>
    </span>
  );
}

/** Placeholders a recorded statement keeps instead of values; such text can't run as it is. */
function runnable(text: string): boolean {
  return !/(\$\d+|@P\d+|@p\d+|(^|[\s(,=<>])\?($|[\s),]))/.test(text);
}

type Measurement = { status: "measuring" } | { status: "ready"; value: Plan } | ({ status: "error" } & Failure);

/**
 * The actual run of a query: SQL Server's kept last actual plan when it has one, otherwise a calm explanation of why not
 * and the safe ways to get one (turn the setting on, measure once, or open it in the editor with real values).
 */
export function LastActualRun(props: { connection: string; engine: Engine; query: QueryStat; planId: string | null; reportId: string; look: PlanLook; actions?: ReactNode }) {
  const { connection, engine, query, planId, reportId, look, actions } = props;
  const product = useStore((s) => currentReport(s)?.snapshot.server.product);
  const [copied, setCopied] = useState(false);
  const requests = useRef(new LatestRequest()).current;

  const language = useLanguage();
  const chosen = useMemo(() => ({ connection, queryId: query.id, planId, reportId, language }), [connection, query.id, planId, reportId, language]);
  const kept = useResource(chosen, async ({ connection, queryId, planId, reportId }, signal) => {
    const target = shownConnection(connection);
    return (await api(signal)).lastActualPlan(
      target,
      queryId,
      planId,
      reportId,
      takePlanRead([connection, reportId, queryId, planId, "actual"]),
    );
  });
  // A person's own measurement stands in for the kept run it was started from.
  const [measured, setMeasured] = useState<{ of: typeof chosen; run: Measurement } | null>(null);
  const measurement = measured?.of === chosen ? measured.run : null;
  const state = measurement ?? kept;
  useEffect(() => () => requests.invalidate(), [chosen, requests]);

  const measure = async () => {
    const current = requests.start();
    const show = (run: Measurement) => { if (current()) setMeasured({ of: chosen, run }); };
    show({ status: "measuring" });
    try {
      // This runs the statement, so it goes to the server on screen now, and not at all once nobody waits for it.
      const target = shownConnection(connection);
      const client = await api();
      if (!current()) return;
      show({ status: "ready", value: await client.explain(target, query.text, "analyze", true) });
    } catch (e) {
      const { error, nativeDetail } = operationError(e);
      show({ status: "error", error, nativeDetail });
    }
  };

  // Without a plan to head, the controls keep their place on the plan's header line.
  const head = actions ? <PlanHead kindLabel={t("ui.common.last_run")} actions={actions} /> : null;
  if (state.status !== "ready" && state.status !== "error") {
    return (
      <>
        {head}
        <div className="plan-skeleton" aria-busy="true">
          <div className="sk-line sk-line-short" />
          <div className="sk-cards">
            <span />
            <span />
            <span />
          </div>
          <div className="muted">{state.status === "measuring" ? t("ui.actual_run.measuring") : t("ui.actual_run.loading")}</div>
        </div>
      </>
    );
  }
  if (state.status === "ready") {
    return (
      <>
        {measurement && (
          <div className="actual-origin">
            <Activity size={12} /> {measurementOrigin(state.value.facts.execution_protection)}
          </div>
        )}
        <PlanSurface key={`actual-${query.id}-${planId}`} plan={state.value} look={look} actions={actions} />
      </>
    );
  }

  const settingOff = state.error.detail === "actual-plan-statistics-unavailable";
  const populationUnverified = state.error.detail === "actual-plan-execution-population-unverified";
  const identityUnverified = state.error.detail === "actual-plan-identity-unverified";
  const canRun = !populationUnverified && !identityUnverified && runnable(query.text);
  return (
    <>
      {head}
      <div className="actual-missing">
        <div className="am-title">{settingOff ? t("ui.actual_run.setting_off", { engine: serverName(engine, product) }) : state.error.message}</div>
        <p className="am-body">
          {populationUnverified || identityUnverified ? state.error.hint : settingOff ? (
            tx("ui.actual_run.setting_explain", { engine: serverName(engine, product) }, { setting: <span className="mono">LAST_QUERY_PLAN_STATS</span> })
          ) : evidencePresentation(engine).retained_actual_plans ? (
            state.error.hint
          ) : (
            <>
              {t("ui.actual_run.only_while_measured", { engine: serverName(engine, product) })} {canRun ? t("ui.actual_run.can_run") : t("ui.actual_run.placeholders")}
            </>
          )}
        </p>
        <NativeErrorDetail text={state.nativeDetail} />
        {settingOff && (
          <div className="am-code">
            <code>{TURN_ON}</code>
            <button type="button"
              className="btn small"
              onClick={() =>
                copyAndTell(TURN_ON).then((ok) => {
                  if (!ok) return;
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1500);
                })
              }
            >
              {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? t("ui.common.copied") : t("ui.common.copy")}
            </button>
          </div>
        )}
        <div className="am-actions">
          {canRun && (
            <button type="button" className="btn primary" onClick={measure} title={t("ui.actual_run.measure_hint")}>
              <Play size={13} /> {t("ui.actual_run.measure")}
            </button>
          )}
          <OpenQueryInEditor engine={engine} query={query} />
        </div>
      </div>
    </>
  );
}
