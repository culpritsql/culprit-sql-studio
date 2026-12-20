import {
  ArrowRightLeft,
  CircleCheck,
  FileDiff,
  Flag,
  Gauge,
  KeyRound,
  MemoryStick,
  Ruler,
  Split,
  Variable,
} from "lucide-react";
import { useId, type ReactNode } from "react";
import { useViewer } from "./host.js";
import type { Translate } from "./messages.js";
import { tabListKeys } from "./interactions.js";
import { PropsCompare } from "./PlanDiffProperties.js";
import type { ChangeKind, PlanDiff, Scenario, ScenarioKind } from "./types.js";
import type { ViewerNode, ViewerPlan } from "./viewer-plan.js";

export type DiffTab = "changes" | "why" | "props";
export type DiffShortcuts = Record<DiffTab | "step", string>;

const CHANGE_TONE: Record<ChangeKind, string> = {
  access: "warn",
  operator: "warn",
  added: "good",
  removed: "bad",
  cost: "info",
  rows: "info",
  warning: "warn",
};

function changeLabel(t: Translate, kind: ChangeKind): string {
  switch (kind) {
    case "access":
      return t("ui.plan_compare.change.access");
    case "operator":
      return t("ui.plan_compare.change.operator");
    case "added":
      return t("ui.plan_compare.change.added");
    case "removed":
      return t("ui.plan_compare.change.removed");
    case "cost":
      return t("ui.plan_compare.change.cost");
    case "rows":
      return t("ui.plan_compare.change.rows");
    case "warning":
      return t("ui.plan_compare.change.warning");
  }
}

const SCENARIO_ICON: Record<ScenarioKind, ReactNode> = {
  statement: <FileDiff size={15} />,
  "plan-kind": <Flag size={15} />,
  estimator: <Gauge size={15} />,
  parameters: <Variable size={15} />,
  estimates: <Ruler size={15} />,
  index: <KeyRound size={15} />,
  conversion: <ArrowRightLeft size={15} />,
  parallelism: <Split size={15} />,
  memory: <MemoryStick size={15} />,
};

function scenarioLabel(t: Translate, kind: ScenarioKind): string {
  switch (kind) {
    case "statement":
      return t("ui.plan_compare.scenario.statement");
    case "plan-kind":
      return t("ui.plan_compare.scenario.plan_kind");
    case "estimator":
      return t("ui.plan_compare.scenario.estimator");
    case "parameters":
      return t("ui.plan_compare.scenario.parameters");
    case "estimates":
      return t("ui.plan_compare.scenario.estimates");
    case "index":
      return t("ui.plan_compare.scenario.index");
    case "conversion":
      return t("ui.plan_compare.scenario.conversion");
    case "parallelism":
      return t("ui.plan_compare.scenario.parallelism");
    case "memory":
      return t("ui.plan_compare.scenario.memory");
  }
}

function Changes({ diff, active, pickChange }: {
  diff: PlanDiff;
  active: number | null;
  pickChange: (index: number) => void;
}) {
  const { t } = useViewer();
  return diff.changes.length === 0 ? (
    <div className="cmp-empty">
      <CircleCheck size={18} />
      <div>
        <b>{diff.same_shape ? t("ui.plan_compare.same_steps") : t("ui.plan_compare.minor_steps")}</b>
        <div className="muted">{t("ui.plan_compare.same_steps_detail")}</div>
      </div>
    </div>
  ) : (
    <ul className="cmp-changes">
      {diff.changes.map((c, i) => (
        <li key={i}>
          <button type="button" className={`cmp-change ${active === i ? "on" : ""}`} onClick={() => pickChange(i)}>
            <span className={`cmp-tag ${CHANGE_TONE[c.kind]}`}>{changeLabel(t, c.kind)}</span>
            <span className="cmp-change-text">
              <span className="cmp-title">{c.title}</span>
              {c.detail && <span className="cmp-detail">{c.detail}</span>}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Scenarios({ diff, pickScenario }: { diff: PlanDiff; pickScenario: (scenario: Scenario) => void }) {
  const { t } = useViewer();
  return diff.scenarios.length === 0 ? (
    <div className="cmp-empty">
      <CircleCheck size={18} />
      <div>
        <b>{t("ui.plan_compare.same_conditions")}</b>
        <div className="muted">{t("ui.plan_compare.same_conditions_detail")}</div>
      </div>
    </div>
  ) : (
    <ul className="cmp-scenarios">
      {diff.scenarios.map((s, i) => (
        <li key={i} className="cmp-scenario">
          <span className="cmp-scenario-icon" aria-hidden>
            {SCENARIO_ICON[s.kind]}
          </span>
          <div>
            <div className="cmp-scenario-kind">{scenarioLabel(t, s.kind)}</div>
            <div className="cmp-title">{s.title}</div>
            {s.detail && <div className="cmp-detail wrap">{s.detail}</div>}
            {(s.a != null || s.b != null) && (
              <button
                type="button"
                className="link"
                onClick={() => pickScenario(s)}
              >
                {t("ui.plan_compare.show_step")}
              </button>
            )}
          </div>
        </li>
      ))}
    </ul>
  );
}

function TabButton({ id, tab, label, onPick, count: n, shortcut, panel }: {
  id: DiffTab;
  tab: DiffTab;
  label: string;
  onPick: (tab: DiffTab) => void;
  count?: number;
  shortcut?: string;
  panel: string;
}) {
  const { count } = useViewer();
  const selected = id === tab;
  return (
    <button
      type="button" role="tab" id={`${panel}-${id}`} aria-controls={panel}
      aria-selected={selected} tabIndex={selected ? 0 : -1}
      className={`cmp-tab ${selected ? "on" : ""}`} onClick={() => onPick(id)}
      title={shortcut && `${label} (${shortcut})`}
    >
      {label}
      {n != null && <span className="cmp-count">{count(n)}</span>}
    </button>
  );
}

type DetailsProps = {
  diff: PlanDiff;
  tab: DiffTab;
  setTab: (tab: DiffTab) => void;
  active: number | null;
  pickChange: (index: number) => void;
  pickScenario: (scenario: Scenario) => void;
  a: ViewerPlan;
  b: ViewerPlan;
  nodeA: ViewerNode | null;
  nodeB: ViewerNode | null;
  names: [string, string];
  shortcuts?: DiffShortcuts;
};

export function PlanDiffDetails({ diff, tab, setTab, active, pickChange, pickScenario, a, b, nodeA, nodeB, names, shortcuts }: DetailsProps) {
  const { t } = useViewer();
  const panel = useId();
  return (
    <section className="cmp-panel">
      <div className="cmp-tabs" role="tablist" aria-label={t("ui.plan_compare.details")} onKeyDown={tabListKeys}>
        <TabButton panel={panel} id="changes" shortcut={shortcuts?.changes} tab={tab} onPick={setTab} label={t("ui.plan_compare.tab.changes")} count={diff.changes.length} />
        <TabButton panel={panel} id="why" shortcut={shortcuts?.why} tab={tab} onPick={setTab} label={t("ui.plan_compare.tab.why")} count={diff.scenarios.length} />
        <TabButton panel={panel} id="props" shortcut={shortcuts?.props} tab={tab} onPick={setTab} label={t("ui.plan_compare.tab.props")} />
        {shortcuts && tab === "changes" && diff.changes.length > 0 && (
          <>
            <span className="spacer" />
            <span className="muted cmp-keys">{t("ui.plan_compare.step_keys", { keys: shortcuts.step })}</span>
          </>
        )}
      </div>
      <div className="cmp-body" role="tabpanel" id={panel} aria-labelledby={`${panel}-${tab}`}>
        {tab === "changes" && <Changes diff={diff} active={active} pickChange={pickChange} />}
        {tab === "why" && <Scenarios diff={diff} pickScenario={pickScenario} />}
        {tab === "props" && <PropsCompare a={nodeA} b={nodeB} planA={a} planB={b} names={names} />}
      </div>
    </section>
  );
}
