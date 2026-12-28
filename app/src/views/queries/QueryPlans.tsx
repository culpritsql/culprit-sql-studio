import { LookToggle, PlanHead, type PlanLook, rememberedLook, rememberLook, usePlanViewer } from "@culpritsql/plan-viewer";
import { Ellipsis, GitCompareArrows, SquareArrowOutUpRight } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { LastActualRun, PlanSourceToggle, type PlanSource } from "../../components/ActualRun";
import { NativeErrorDetail } from "../../components/NativeErrorDetail";
import { PlanSurface } from "../../components/PlanSurface";
import { Menu, MenuItem } from "../../components/ui/Menu";
import type { Plan } from "../../gen/Plan";
import type { Report } from "../../gen/Report";
import { type ApiError, api, operationError } from "../../lib/api";
import { evidencePresentation, measuresRuns } from "../../lib/engines";
import { t } from "../../lib/i18n";
import { addPlan, compare } from "../../lib/plans";
import { queryLabel } from "../../lib/query-label";
import { askForPlanRead, queryPlanReads, retirePlanRead, takePlanRead } from "../../lib/query-plan-reads";
import { workloadSource } from "../../lib/rates";
import type { QueryStat } from "../../lib/report-workload";
import { LatestRequest } from "../../lib/requests";
import { shownConnection, toast } from "../../lib/store";
import type { SavedConnectionTarget } from "../../lib/saved-target";
import { comparisonOrder, PlanVariants } from "./PlanVariants";

type PlanState =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "ready"; plan: Plan }
  | { status: "error"; error: ApiError; nativeDetail?: string };

/** Every plan the engine kept for the query, its numbers, and the selected one drawn as a diagram or a tree. */
export function QueryPlans(props: {
  report: Report;
  query: QueryStat;
  focus: number | null;
  planId: string | null;
  setPlanId: (id: string | null) => void;
}) {
  const { planKindLabel } = usePlanViewer();
  const { report, query, focus, planId, setPlanId } = props;
  const variants = query.plans;
  const cachedHistory = query.plan_history?.kind === "cache";
  const planQuery = cachedHistory && planId !== null ? undefined : query;
  const dominant = variants[0]?.id ?? null;
  const capturedId = query.plan_id ?? (query.plan_history?.kind !== "cache" && variants.length === 1 ? dominant : null);
  const [look, setLook] = useState<PlanLook>(rememberedLook);
  const [source, setSource] = useState<PlanSource>("plan");
  const connection = report.snapshot.connection;
  const [attempt, retry] = useState(0);
  const queryId = query.id;
  const reportId = report.snapshot.id;
  const selection = JSON.stringify([connection, reportId, queryId, planId, attempt]);
  const visiblePlan = useRef(source === "plan");
  visiblePlan.current = source === "plan";
  const requestPlan = (id: string | null) => {
    if (id === planId) return;
    retireComparison();
    askForPlanRead([connection, reportId, queryId, id, source]);
    setPlanId(id);
  };
  const capturedPlan =
    planId != null && query.plan_history?.captured_plan_id === planId && query.plan_history.captured_plan
      ? query.plan_history.captured_plan
      : query.plan && (planId === capturedId || (planId === null && (variants.length === 0 || cachedHistory)))
        ? query.plan
        : null;
  const initial: PlanState = capturedPlan ? { status: "ready", plan: capturedPlan } : { status: "loading" };
  const [loaded, setLoaded] = useState<{ selection: string; state: PlanState }>({ selection, state: initial });
  const state = loaded.selection === selection ? loaded.state : initial;

  useEffect(() => {
    const setPlan = (state: PlanState) => setLoaded({ selection, state });
    if (capturedPlan) {
      takePlanRead([connection, reportId, queryId, planId, "plan"]);
      setPlan({ status: "ready", plan: capturedPlan });
      return;
    }
    const owner = new AbortController();
    setPlan({ status: "loading" });
    let askedFor = false;
    queryPlanReads
      .read(async () => {
        const target = shownConnection(connection);
        const client = await api();
        if (owner.signal.aborted) throw owner.signal.reason;
        askedFor = visiblePlan.current && takePlanRead([connection, reportId, queryId, planId, "plan"]);
        return client.queryPlan(target, queryId, planId, reportId, askedFor);
      }, owner.signal)
      .then((plan) => {
        if (!owner.signal.aborted) setPlan({ status: "ready", plan });
      })
      .catch((failure) => {
        if (owner.signal.aborted) return;
        const { error, nativeDetail } = operationError(failure);
        setPlan({ status: "error", error, nativeDetail: askedFor && visiblePlan.current ? nativeDetail : undefined });
      });
    return () => owner.abort();
  }, [connection, queryId, planId, reportId, selection, capturedPlan]);

  const chooseLook = (next: PlanLook) => {
    setLook(next);
    rememberLook(next);
  };
  const [comparing, setComparing] = useState(false);
  const [comparisonFailure, setComparisonFailure] = useState<{ selection: string; error: ApiError; nativeDetail: string } | null>(null);
  const comparisonRequests = useRef(new LatestRequest()).current;
  const retireComparison = () => {
    comparisonRequests.invalidate();
    setComparing(false);
    setComparisonFailure(null);
  };
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  // Plans opened in the Plans library are named by the statement (verb and table, no values), not by its id.
  const statement = queryLabel(query, { predicate: false }) ?? t("ui.queries.untitled");
  const origin = connection;
  const nameOf = (id: string | null) => (id ? t("ui.queries.plan_named", { id, query: statement }) : statement);
  const planOrigin = (target: SavedConnectionTarget, id: string | null) => ({ target, reportId, queryId, planId: id });
  const comparisonOrigin = (target: SavedConnectionTarget, plan: Plan) => {
    const history = query.plan_history;
    if (history?.captured_plan === plan && history.captured_plan_id != null) return planOrigin(target, history.captured_plan_id);
    if (query.plan === plan) return planOrigin(target, null);
    return undefined;
  };

  /** The dominant plan next to the selected one, or the runner-up when the dominant one is selected (`comparisonOrder`). */
  const compareVariants = async () => {
    const other = planId && planId !== dominant ? planId : variants[1]?.id;
    if (!dominant || !other) return;
    const currentComparison = comparisonRequests.start();
    setComparisonFailure(null);
    setComparing(true);
    try {
      const target = shownConnection(connection);
      const client = await api();
      const load = (id: string) =>
        id === query.plan_history?.captured_plan_id && query.plan_history.captured_plan
          ? Promise.resolve(query.plan_history.captured_plan)
          : id === capturedId && query.plan
            ? Promise.resolve(query.plan)
            : state.status === "ready" && id === planId
              ? Promise.resolve(state.plan)
              : client.queryPlan(target, query.id, id, report.snapshot.id, true);
      const order = comparisonOrder(variants, dominant, other);
      const [first, second] = await Promise.all([load(order[0]), load(order[1])]);
      if (!mounted.current || !currentComparison()) return;
      const side = (id: string, plan: Plan) => ({
        plan,
        name: nameOf(id),
        origin,
        source: planOrigin(target, id),
        comparisonSource: comparisonOrigin(target, plan),
        query: query.plan_history?.kind === "cache" ? undefined : { ...query, plan_id: id },
      });
      compare(side(order[0], first), side(order[1], second));
    } catch (e) {
      if (!mounted.current || !currentComparison()) return;
      const { error, nativeDetail } = operationError(e);
      toast(error.message);
      if (nativeDetail !== undefined) {
        setComparisonFailure({ selection, error, nativeDetail });
      }
    } finally {
      if (mounted.current && currentComparison()) setComparing(false);
    }
  };

  const comparisonError = comparisonFailure?.selection === selection ? comparisonFailure : null;
  const inlineError = comparisonError ?? (source === "plan" && state.status === "error" ? state : null);
  const retryRead = () => {
    if (comparisonError) {
      void compareVariants();
    } else {
      askForPlanRead([connection, reportId, queryId, planId, "plan"]);
      retry((n) => n + 1);
    }
  };
  const selectedKind = state.status === "ready" ? state.plan.kind : capturedPlan?.kind;
  const sourceLabel =
    selectedKind === "compiled" || selectedKind === "generic"
      ? planKindLabel({ kind: selectedKind })
      : selectedKind === "actual"
        ? t("ui.queries.actual_plan")
        : evidencePresentation(report.snapshot.server.engine).retained_actual_plans
          ? report.snapshot.workload
            ? workloadSource(report.snapshot.workload)
            : t("ui.queries.tab.plan")
          : t("ui.queries.estimated_plan");
  const ready = source === "plan" && state.status === "ready" ? state.plan : null;
  const chooseSource = (next: PlanSource) => {
    if (next === source) return;
    retirePlanRead();
    if (next === "actual") askForPlanRead([connection, reportId, queryId, planId, "actual"]);
    setSource(next);
    retireComparison();
    if (next === "actual") {
      setLoaded((previous) =>
        previous.state.status === "error" ? { ...previous, state: { status: "error", error: previous.state.error } } : previous,
      );
    }
  };

  // Opening in Plans and comparing are occasional: they wait behind one menu at the end of the header line.
  const controls = (
    <>
      {measuresRuns(report.snapshot.server.engine) && <PlanSourceToggle value={source} onChange={chooseSource} />}
      <LookToggle look={look} onChange={chooseLook} />
      {(ready || variants.length > 1) && (
        <Menu
          label={t("ui.queries.plan_actions")}
          title={t("ui.queries.plan_actions")}
          triggerClassName="btn icon ghost"
          align="end"
          trigger={comparing ? <span className="spinner small" /> : <Ellipsis size={14} />}
        >
          {ready && (
            <MenuItem
              icon={<SquareArrowOutUpRight size={13} />}
              onSelect={() => {
                try {
                  const target = shownConnection(connection);
                  addPlan(ready, nameOf(planId), origin, {
                    source: planOrigin(target, planId),
                    comparisonSource: comparisonOrigin(target, ready),
                    query: planQuery ? { ...planQuery, plan_id: planId } : undefined,
                  });
                } catch (e) {
                  toast(operationError(e).error.message);
                }
              }}
            >
              {t("ui.queries.open_in_plans")}
            </MenuItem>
          )}
          {variants.length > 1 && (
            <MenuItem icon={<GitCompareArrows size={13} />} disabled={comparing} onSelect={() => void compareVariants()}>
              {t("ui.queries.compare_plans")}
            </MenuItem>
          )}
        </Menu>
      )}
    </>
  );

  return (
    <section className="query-plans">
      <PlanVariants report={report} query={query} planId={planId} onChoose={requestPlan} />
      {source === "actual" && (
        <LastActualRun
          connection={connection}
          engine={report.snapshot.server.engine}
          query={query}
          planId={planId}
          reportId={report.snapshot.id}
          look={look}
          actions={controls}
        />
      )}
      {ready && (
        <PlanSurface
          key={`${query.id}-${planId}`}
          plan={ready}
          query={planQuery ? { ...planQuery, plan_id: planId } : undefined}
          focus={planId === capturedId ? focus : null}
          look={look}
          actions={controls}
          kindLabel={sourceLabel}
        />
      )}
      {source === "plan" && !ready && <PlanHead kindLabel={sourceLabel} actions={controls} />}
      {source === "plan" && state.status === "loading" && (
        <div className="empty query-plans-loading">
          <div className="spinner" />
          {t("ui.queries.loading_plan")}
        </div>
      )}
      {inlineError && (
        <div className="notice">
          <div>
            <b>{inlineError.error.code === "not_found" ? t("ui.queries.no_plan") : t("ui.queries.plan_read_failed")}</b>{" "}
            {inlineError.error.message}
            {inlineError.error.hint && <div className="muted">{inlineError.error.hint}</div>}
            <NativeErrorDetail text={inlineError.nativeDetail} />
            <button type="button" className="btn" onClick={retryRead}>
              {t("ui.common.try_again")}
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
