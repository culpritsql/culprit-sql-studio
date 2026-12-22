import { Activity, Check, Copy, History, Play } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { QueryStat } from "../lib/report-workload";
import type { Engine } from "../gen/Engine";
import type { Plan } from "../gen/Plan";
import { api, operationError, type ApiError } from "../lib/api";
import { OpenQueryInEditor } from "./OpenQueryInEditor";
import { evidencePresentation, serverName } from "../lib/engines";
import { t } from "../lib/i18n";
import { tx } from "../lib/message-parts";
import { currentReport, shownConnection, useStore } from "../lib/store";
import { NativeErrorDetail } from "./NativeErrorDetail";
import { takePlanRead } from "../lib/query-plan-reads";
import { LatestRequest } from "../lib/requests";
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

type State =
  | { status: "loading" }
  | { status: "ready"; plan: Plan; measured: boolean }
  | { status: "missing"; error: ApiError; nativeDetail?: string }
  | { status: "measuring" };

/**
 * The actual run of a query: SQL Server's kept last actual plan when it has one, otherwise a calm explanation of why not
 * and the safe ways to get one (turn the setting on, measure once, or open it in the editor with real values).
 */
export function LastActualRun(props: { connection: string; engine: Engine; query: QueryStat; planId: string | null; reportId: string; look: PlanLook; actions?: ReactNode }) {
  const { connection, engine, query, planId, reportId, look, actions } = props;
  const product = useStore((s) => currentReport(s)?.snapshot.server.product);
  const [state, setRun] = useState<State>({ status: "loading" });
  const [copied, setCopied] = useState(false);
  const requests = useRef(new LatestRequest()).current;

  useEffect(() => {
    const current = requests.start();
    setRun({ status: "loading" });
    let askedFor = false;
    api()
      .then((client) => {
        if (!current()) return;
        askedFor = takePlanRead([connection, reportId, query.id, planId, "actual"]);
        return client.lastActualPlan(connection, query.id, planId, reportId, askedFor);
      })
      .then((plan) => { if (current() && plan) setRun({ status: "ready", plan, measured: false }); })
      .catch((e) => {
        if (!current()) return;
        const { error, nativeDetail } = operationError(e);
        setRun({ status: "missing", error, nativeDetail: askedFor ? nativeDetail : undefined });
      });
    return () => requests.invalidate();
  }, [connection, query.id, planId, reportId, requests]);

  const measure = async () => {
    const current = requests.start();
    setRun({ status: "measuring" });
    try {
      const target = shownConnection(connection);
      const plan = await (await api()).explain(target, query.text, "analyze", true, true);
      if (current()) setRun({ status: "ready", plan, measured: true });
    } catch (e) {
      if (!current()) return;
      const { error, nativeDetail } = operationError(e);
      setRun({ status: "missing", error, nativeDetail });
    }
  };

  // Without a plan to head, the controls keep their place on the plan's header line.
  const head = actions ? <PlanHead kindLabel={t("ui.common.last_run")} actions={actions} /> : null;
  if (state.status === "loading" || state.status === "measuring") {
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
        {state.measured && (
          <div className="actual-origin">
            <Activity size={12} /> {measurementOrigin(state.plan.facts.execution_protection)}
          </div>
        )}
        <PlanSurface key={`actual-${query.id}-${planId}`} plan={state.plan} look={look} actions={actions} />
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
        <div className="am-title">{settingOff ? t("ui.actual_run.setting_off") : state.error.message}</div>
        <p className="am-body">
          {populationUnverified || identityUnverified ? state.error.hint : settingOff ? (
            tx("ui.actual_run.setting_explain", {}, { setting: <span className="mono">LAST_QUERY_PLAN_STATS</span> })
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
