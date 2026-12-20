import { Link2, Unlink2 } from "lucide-react";
import { useEffect, useRef, useState, type RefObject } from "react";
import { useViewer } from "./host.js";
import { planEngineName, type PlanQueryIdentity } from "./plan.js";
import { PlanDiagram, type Mark } from "./PlanDiagram.js";
import { PlanView } from "./PlanView.js";
import type { PlanDiff } from "./types.js";
import type { ViewerPlan } from "./viewer-plan.js";

export type PlanDiffLook = "diagram" | "tree";

const INITIAL_ZOOM = 0.8;
const REGION_COLORS = 6;

function annotations() {
  return { marks: new Map<number, Mark>(), tints: new Map<number, number>(), matches: new Map<number, number>() };
}

export function comparisonSides(diff: PlanDiff | null) {
  const a = annotations();
  const b = annotations();
  if (diff) {
    for (const match of diff.matches) {
      a.matches.set(match.a, match.b);
      b.matches.set(match.b, match.a);
    }
    diff.regions.forEach((region, index) => {
      const color = index % REGION_COLORS;
      for (const id of region.a) a.tints.set(id, color);
      for (const id of region.b) b.tints.set(id, color);
    });
    for (const change of diff.changes) {
      if (change.kind !== "access" && change.kind !== "operator") continue;
      if (change.a != null) a.marks.set(change.a, "changed");
      if (change.b != null) b.marks.set(change.b, "changed");
    }
    for (const id of diff.only_a) a.marks.set(id, "removed");
    for (const id of diff.only_b) b.marks.set(id, "added");
  }
  return { a, b };
}

type ViewControls = {
  look: PlanDiffLook;
  setLook: (look: PlanDiffLook) => void;
  sync: boolean;
  setSync: (sync: boolean) => void;
};

function CanvasControls({ look, setLook, sync, setSync }: ViewControls) {
  const { t } = useViewer();
  return (
    <div className="cmp-canvas-bar">
      <div className="cmp-canvas-controls">
        <span className="seg" role="group" aria-label={t("ui.plan_compare.plan_view")}>
          <button type="button" aria-pressed={look === "diagram"} className={look === "diagram" ? "on" : ""} onClick={() => setLook("diagram")}>
            {t("ui.plan_compare.diagram")}
          </button>
          <button type="button" aria-pressed={look === "tree"} className={look === "tree" ? "on" : ""} onClick={() => setLook("tree")}>
            {t("ui.plan_compare.tree")}
          </button>
        </span>
        {look === "diagram" && (
          <button
            type="button"
            className={`btn ghost cmp-sync ${sync ? "on" : ""}`}
            aria-pressed={sync}
            title={sync ? t("ui.plan_compare.sync_on") : t("ui.plan_compare.sync_off")}
            onClick={() => setSync(!sync)}
          >
            {sync ? <Link2 size={13} /> : <Unlink2 size={13} />} {t("ui.plan_compare.sync")}
          </button>
        )}
      </div>
      {look === "diagram" && (
        <div className="cmp-legend" aria-hidden>
          <span className="cmp-key">
            <i className="tint" /> {t("ui.plan_compare.legend.same")}
          </span>
          <span className="cmp-key">
            <i className="changed" /> {t("ui.plan_compare.legend.changed")}
          </span>
          <span className="cmp-key">
            <i className="only" /> {t("ui.plan_compare.legend.only")}
          </span>
        </div>
      )}
    </div>
  );
}

type Side = {
  name: string;
  plan: ViewerPlan;
  query?: PlanQueryIdentity | null;
  annotations: ReturnType<typeof annotations>;
  selected: number | null;
  onSelect: (id: number) => void;
};

type Canvas = {
  label: "A" | "B";
  side: Side;
  innerRef: RefObject<HTMLDivElement | null>;
  look: PlanDiffLook;
  zoom?: number;
  setZoom: (zoom: number) => void;
};

function PlanSide({ label, side, innerRef, look, zoom, setZoom }: Canvas) {
  const { t } = useViewer();
  const { name, plan, query, selected, onSelect } = side;
  useEffect(() => {
    if (selected == null) return;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const frame = requestAnimationFrame(() => {
      innerRef.current?.querySelector(`[data-node="${selected}"]`)?.scrollIntoView({
        block: "nearest", inline: "center", behavior: reduce ? "auto" : "smooth",
      });
    });
    return () => cancelAnimationFrame(frame);
  }, [innerRef, selected, look]);
  return (
    <div className="compare-side" ref={innerRef}>
      <div className="compare-side-head">
        <span className="side-badge">{label}</span>
        <b>{name}</b>
        <span className="muted">{t("ui.plan_compare.side_meta", { engine: planEngineName(plan), kind: plan.kind })}</span>
      </div>
      {look === "diagram" ? (
        <PlanDiagram plan={plan} query={query} marks={side.annotations.marks} tints={side.annotations.tints}
          selectedId={selected} initialZoom={INITIAL_ZOOM} zoom={zoom} onZoomChange={setZoom}
          showProps={false} onSelect={onSelect} />
      ) : (
        <PlanView plan={plan} query={query} selectedId={selected} onSelect={onSelect} />
      )}
    </div>
  );
}

function alignScroll(left: HTMLElement, right: HTMLElement) {
  let pending: number | null = null;
  const mirror = (from: HTMLElement, to: HTMLElement) => () => {
    if (pending !== null) return;
    const width = from.scrollWidth - from.clientWidth;
    const height = from.scrollHeight - from.clientHeight;
    to.scrollLeft = width > 0 ? (from.scrollLeft / width) * (to.scrollWidth - to.clientWidth) : 0;
    to.scrollTop = height > 0 ? (from.scrollTop / height) * (to.scrollHeight - to.clientHeight) : 0;
    pending = requestAnimationFrame(() => { pending = null; });
  };
  const toRight = mirror(left, right);
  const toLeft = mirror(right, left);
  left.addEventListener("scroll", toRight, { passive: true });
  right.addEventListener("scroll", toLeft, { passive: true });
  return () => {
    left.removeEventListener("scroll", toRight);
    right.removeEventListener("scroll", toLeft);
    if (pending !== null) cancelAnimationFrame(pending);
  };
}

export function PlanDiffSides({ a, b, ...controls }: { a: Side; b: Side } & ViewControls) {
  const { sync, look } = controls;
  const [zoom, setZoom] = useState(INITIAL_ZOOM);
  const left = useRef<HTMLDivElement>(null);
  const right = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!sync || look !== "diagram") return;
    const first = left.current?.querySelector<HTMLElement>(".diagram-scroll");
    const second = right.current?.querySelector<HTMLElement>(".diagram-scroll");
    if (first && second) return alignScroll(first, second);
  }, [sync, look, a.plan, b.plan]);
  const canvas = { look, zoom: sync ? zoom : undefined, setZoom };
  return (
    <>
      <CanvasControls {...controls} />
      <div className="compare-sides">
        <PlanSide label="A" side={a} innerRef={left} {...canvas} />
        <PlanSide label="B" side={b} innerRef={right} {...canvas} />
      </div>
    </>
  );
}
