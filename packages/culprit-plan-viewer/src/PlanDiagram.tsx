import { Flame, Map as MapIcon, Maximize2, Minus, Plus, Scan, Search, TriangleAlert } from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { key } from "./messages.js";
import { CARD_H, CARD_W, PAD, compactOperators, diagramEdges, drawn, layout, px, py } from "./diagram-layout.js";
import { DiagramEdges, DiagramMinimap } from "./DiagramGraphics.js";
import { heat, operatorTree } from "./operator-tree.js";
import { PlanSearch, useExpandedPaths, usePlanSearch } from "./PlanSearch.js";
import { useDiagramViewport, type ZoomControlsProps } from "./use-diagram-viewport.js";
import { ActualSummary } from "./ActualSummary.js";
import { useViewer } from "./host.js";
import {
  allNodes,
  costBasis as basis,
  canPlanEstimates,
  estRows,
  estRowsForRuns,
  insightsByNode,
  misestimate,
  rowsOut,
  serverName,
  uncostedSteps,
  type PlanQueryIdentity,
} from "./plan.js";
import { NodeDetails } from "./NodeDetails.js";
import { OpIcon } from "./OpIcon.js";
import type { PlanViewerTheme } from "./PlanViewer.js";
import type { ViewerInsight, ViewerNode, ViewerPlan } from "./viewer-plan.js";

export function compactOp(op: string): string {
  return op
    .replace(/^(Clustered|Nonclustered|Columnstore|Clustered Columnstore) Index (?=\S)/i, "$1 ")
    .replace(/^(Unique|Subquery) index lookup$/i, "$1 lookup")
    .replace(/^Table-valued function$/i, "Table function");
}

export type Mark = "changed" | "added" | "removed";
export type DiagramLens = "time" | "cost" | "rows" | "reads";

const MARK_LABEL: Record<Mark, string> = {
  changed: key("ui.plan_diagram.mark_changed"),
  added: key("ui.plan_diagram.mark_only_here"),
  removed: key("ui.plan_diagram.mark_only_here"),
};

export const costBasis = basis;

function nodeReadsValue(n: ViewerNode): number | null {
  return n.runtime?.logical_reads ?? n.rows_read ?? null;
}

export function CostStrip({ plan, query, focus, onPick }: { plan: ViewerPlan; query?: PlanQueryIdentity | null; focus?: number | null; onPick: (id: number) => void }) {
  const { duration, findingNoShareReason, percent, planShares, t } = useViewer();
  const shares = useMemo(() => planShares(plan, query), [plan, query, planShares]);
  const operators = allNodes(plan.root);
  const focused = operators.find((n) => n.id === focus);
  const note = shares.basis === "cost" && focused ? findingNoShareReason(plan, focused, query) ?? shares.note : shares.note;
  if (shares.basis !== "time" && !canPlanEstimates(plan.engine)) {
    return (
      <div className="cost-strip">
        <p className="cost-strip-note">{t("ui.plan_diagram.access_path_only", { engine: serverName(plan.engine) })}</p>
      </div>
    );
  }
  const own = (n: ViewerNode) => shares.stated.get(n.id) ?? 0;
  const top = operators
    .filter((n) => own(n) > 0)
    .sort((a, b) => own(b) - own(a))
    .slice(0, 4);
  if (top.length === 0 && note) {
    return (
      <div className="cost-strip">
        <div className="cost-strip-label">{t("ui.plan_diagram.cost_goes")}</div>
        <p className="cost-strip-note">{note}</p>
      </div>
    );
  }
  const rest = Math.max(0, 1 - top.reduce((s, n) => s + own(n), 0));
  return (
    <div className="cost-strip">
      <div className="cost-strip-label">{shares.basis === "time" ? t("ui.plan_diagram.time_went", { time: duration(shares.total) }) : t("ui.plan_diagram.cost_goes")}</div>
      <div className="cost-bar">
        {top.map((n) => (
          <button
            type="button"
            key={n.id}
            className={n.id === shares.hottest?.id ? "hottest" : ""}
            style={{ flex: own(n), background: heat(own(n), "var(--sunken)") }}
            title={`${n.op} ${percent(own(n))}`}
            onClick={() => onPick(n.id)}
          />
        ))}
        {rest > 0.005 && <span style={{ flex: rest, background: "var(--sunken)" }} title={t("ui.plan_diagram.everything_else", { share: percent(rest) })} />}
      </div>
      <div className="cost-legend">
        {top.map((n) => (
          <button type="button" key={n.id} onClick={() => onPick(n.id)}>
            <OpIcon node={n} size={12} />
            <b>{percent(own(n))}</b> {n.op}
            {n.object && <span className="mono muted"> {n.object.split(".").pop()}</span>}
            {n.kind === "parallelism" && <span className="muted"> · {t("ui.plan_diagram.passing_rows")}</span>}
          </button>
        ))}
      </div>
      {shares.note && <p className="cost-strip-note">{shares.note}</p>}
    </div>
  );
}

export function PlanDiagram(props: {
  plan: ViewerPlan;
  query?: PlanQueryIdentity | null;
  focus?: number | null;
  marks?: Map<number, Mark>;
  selectedId?: number | null;
  onSelect?: (id: number) => void;
  initialZoom?: number;
  badge?: string;
  bare?: boolean;
  tints?: Map<number, number>;
  zoom?: number;
  onZoomChange?: (zoom: number) => void;
  showProps?: boolean;
  showHeader?: boolean;
  showActualSummary?: boolean;
  showCostStrip?: boolean;
  showInsights?: boolean;
  showControls?: boolean;
  showMinimap?: boolean;
  lens?: DiagramLens;
  defaultLens?: DiagramLens;
  height?: number | string;
  kindLabel?: string;
  overlay?: (node: ViewerNode, box: { x: number; y: number; w: number; h: number }) => ReactNode;
  theme?: PlanViewerTheme;
  className?: string;
}) {
  const { cost, findingNoShareReason, noShareReason, percent, planKindLabel, planShares, rows, t } = useViewer();
  const {
    plan,
    query,
    focus,
    marks,
    selectedId,
    onSelect,
    initialZoom,
    badge,
    bare,
    tints,
    onZoomChange,
    overlay,
    kindLabel,
    showHeader = !bare,
    showActualSummary = !bare,
    showCostStrip = !bare,
    showInsights = true,
    showControls = true,
    height: customHeight,
    theme,
    className,
  } = props;
  const reason = (n: ViewerNode) => (focus === n.id ? findingNoShareReason(plan, n, query) : noShareReason(plan, n, query));
  const total = basis(plan);
  const shares = useMemo(() => planShares(plan, query), [plan, query, planShares]);
  const shareOf = (n: ViewerNode) => shares.stated.get(n.id) ?? null;
  const planCost = plan.total_cost || plan.root.subtree_cost;
  const estimates = canPlanEstimates(plan.engine) || shares.basis === "time";
  const tree = useMemo(() => operatorTree(plan.root), [plan.root]);
  const { nodes } = tree;
  const flagged = useMemo(() => (showInsights ? insightsByNode(plan) : new Map<number, ViewerInsight[]>()), [plan, showInsights]);
  const hottest = shares.hottest;
  const target = selectedId ?? focus ?? hottest?.id ?? plan.root.id;

  // Available metric lenses for coloring cards
  const availableLenses = useMemo<DiagramLens[]>(() => {
    const out: DiagramLens[] = [];
    if (shares.basis === "time") out.push("time");
    if (canPlanEstimates(plan.engine) && total > 0) out.push("cost");
    if (nodes.some((n) => (rowsOut(plan, n) ?? 0) > 0)) out.push("rows");
    if (nodes.some((n) => (nodeReadsValue(n) ?? 0) > 0)) out.push("reads");
    return out;
  }, [plan, nodes, shares.basis, total]);

  const fallbackLens: DiagramLens =
    props.defaultLens && availableLenses.includes(props.defaultLens)
      ? props.defaultLens
      : shares.basis === "time"
        ? "time"
        : availableLenses[0] ?? "cost";
  const [ownLens, setOwnLens] = useState<DiagramLens>(fallbackLens);
  const lens = props.lens && availableLenses.includes(props.lens) ? props.lens : ownLens;
  const setLens = setOwnLens;
  useEffect(() => {
    if (!props.lens && !availableLenses.includes(ownLens)) setOwnLens(fallbackLens);
  }, [availableLenses, ownLens, fallbackLens, props.lens]);

  const [searchOpen, setSearchOpen] = useState(false);
  const search = usePlanSearch(tree);
  const { matchedIds, matchedSet, trimmedSearch } = search;

  const keep = useMemo(
    () => new Set<number>([...(marks?.keys() ?? []), ...flagged.keys(), ...uncostedSteps(plan).map((n) => n.id), ...matchedIds]),
    [marks, flagged, plan, matchedIds],
  );
  const [expanded, setExpanded] = useExpandedPaths(tree, matchedIds, () => tree.pathsTo([target, ...keep]));
  const [selected, setSelected] = useState<number>(target);
  const hot = useMemo(() => tree.pathsTo([target]), [tree, target]);
  const positions = useMemo(
    () => layout(plan.root, total, expanded, keep, estimates, (n) => shares.statedSubtree.get(n.id) ?? null),
    [plan.root, total, expanded, keep, estimates, shares],
  );
  const { boxes, folds, parentOf, rootVia, width, height } = positions;
  const { scroller, controls, onKeyDown, viewport, gestures, isPanning } = useDiagramViewport({
    width, height, selected, initialZoom, zoom: props.zoom, onZoomChange,
  });
  const { zoom } = controls;
  const [minimapPref, setMinimapPref] = useState<boolean | null>(null);
  const autoMinimap = props.showMinimap ?? (!bare && boxes.length >= 6);
  const showMinimap = minimapPref ?? autoMinimap;

  const maxRows = Math.max(1, ...nodes.map((node) => rowsOut(plan, node) ?? 0));
  const maxReads = Math.max(1, ...nodes.map((node) => nodeReadsValue(node) ?? 0));
  const selectedNode = nodes.find((n) => n.id === selected) ?? null;

  // Lens metric projection per card
  const lensValue = useCallback(
    (n: ViewerNode): { ratio: number | null; text: string | null } => {
      if (lens === "time" || lens === "cost") {
        const ratio = (lens === "time" ? shares.stated : shares.cost).get(n.id) ?? null;
        return { ratio, text: ratio == null ? null : percent(ratio) };
      }
      if (lens === "rows") {
        const r = rowsOut(plan, n);
        return { ratio: r != null ? r / maxRows : null, text: r != null ? rows(r) : null };
      }
      const rd = nodeReadsValue(n);
      return { ratio: rd != null ? rd / maxReads : null, text: rd != null ? rows(rd) : null };
    },
    [lens, shares.stated, shares.cost, plan, maxRows, maxReads, percent, rows],
  );

  const requested = selectedId == null ? undefined : nodes.find((n) => n.id === selectedId);
  const visibleId = requested ? drawn(requested, total, keep).node.id : null;
  useEffect(() => {
    if (visibleId == null) return;
    setSelected(visibleId);
    setExpanded((prev) => new Set([...prev, ...tree.pathsTo([visibleId])]));
  }, [tree, visibleId, setExpanded]);

  const edges = useMemo(() => diagramEdges(plan, positions, hot), [plan, positions, hot]);

  const select = (id: number) => {
    setSelected(id);
    onSelect?.(id);
  };

  const lensLabel = (l: DiagramLens): string => {
    switch (l) {
      case "time":
        return t("ui.plan_diagram.lens.time");
      case "cost":
        return t("ui.plan_diagram.lens.cost");
      case "rows":
        return t("ui.plan_diagram.lens.rows");
      case "reads":
        return t("ui.plan_diagram.lens.reads");
    }
  };

  const lensControl = availableLenses.length > 1 && (
    <span className="seg plan-lens" role="group" aria-label={t("ui.plan_diagram.lens.label")}>
      {availableLenses.map((item) => (
        <button key={item} type="button" className={lens === item ? "on" : ""} aria-pressed={lens === item} onClick={() => setLens(item)}>
          {lensLabel(item)}
        </button>
      ))}
    </span>
  );
  const searchControl = (
    <PlanSearch search={search} selected={selected} onSelect={select} onClose={showHeader ? undefined : () => setSearchOpen(false)} />
  );
  const zoomControls = (
    <ZoomControls
      {...controls}
      showMinimap={showMinimap}
      onToggleMinimap={() => setMinimapPref((prev) => !(prev ?? autoMinimap))}
    />
  );

  const scrollStyle =
    customHeight != null
      ? { height: typeof customHeight === "number" ? `${customHeight}px` : customHeight, maxHeight: "none" }
      : undefined;

  return (
    <div
      className={`culprit-pv plan ${bare ? "bare" : ""} ${customHeight != null ? "has-height" : ""} ${className ?? ""}`}
      data-theme={theme && theme !== "system" ? theme : undefined}
    >
      {showHeader && (
        <div className="plan-head">
          {badge && <span className="side-badge">{badge}</span>}
          <span className="tag">{kindLabel ?? planKindLabel(plan)}</span>
          <span>
            {t("ui.common.plan_operators", { count: nodes.length })}
            {estimates && ` · ${plan.facts.estimated_cost_unavailable ? t("ui.common.plan_cost_unavailable") : t("ui.common.plan_cost", { cost: cost(planCost) })}`}
          </span>
          {plan.warnings.length > 0 && (
            <span className="warn-chip">
              <TriangleAlert size={11} /> {t("ui.plan_diagram.plan_warnings", { count: plan.warnings.length })}
            </span>
          )}
          <span className="spacer" />
          {lensControl}
          {searchControl}
          {showControls && zoomControls}
        </div>
      )}
      {showActualSummary && plan.kind === "actual" && <ActualSummary plan={plan} onPick={select} />}
      {showCostStrip && <CostStrip plan={plan} query={query} focus={focus} onPick={select} />}
      <div
        className="diagram-wrap"
        onKeyDown={onKeyDown}
      >
        {!showHeader && showControls && (
          // Without a header, the lens, search and zoom float over the canvas's corner.
          <div className="diagram-float">
            {!bare && lensControl}
            {!bare &&
              (searchOpen || trimmedSearch ? (
                searchControl
              ) : (
                <button type="button" className="btn icon ghost plan-search-open" title={t("ui.plan_diagram.search_open")} aria-label={t("ui.plan_diagram.search_open")} onClick={() => setSearchOpen(true)}>
                  <Search size={13} />
                </button>
              ))}
            {zoomControls}
          </div>
        )}
        <div
          className={`diagram-scroll can-pan ${isPanning ? "is-panning" : ""}`}
          style={scrollStyle}
          ref={scroller}
          title={isPanning ? undefined : t("ui.plan_diagram.pan_hint")}
          {...gestures}
        >
          <div className={`diagram ${trimmedSearch ? "has-search" : ""}`} style={{ width: width * zoom, height: height * zoom }}>
            <div style={{ width, height, transform: `scale(${zoom})`, transformOrigin: "0 0", position: "relative" }}>
              <DiagramEdges positions={positions} edges={edges} maxRows={maxRows} />
              <div
                className="diagram-result"
                style={{ left: px(boxes.find((b) => !parentOf.has(b.node.id))?.x ?? 0), top: PAD - 4, width: CARD_W }}
                title={rootVia.length ? t("ui.plan_diagram.via", { operators: rootVia.join(", ") }) : undefined}
              >
                {t("ui.plan_diagram.result")}
                {rootVia.length > 0 && <span className="result-via"> · {t("ui.plan_diagram.via", { operators: compactOperators(rootVia) })}</span>}
              </div>
              {boxes.map((b) => {
                const lv = lensValue(b.node);
                return (
                  <PlanCard
                    plan={plan}
                    key={b.node.id}
                    estimates={estimates || lens === "rows" || lens === "reads"}
                    node={b.node}
                    share={lv.ratio}
                    badgeText={lv.text}
                    ownMs={shares.ms.get(b.node.id)}
                    x={px(b.x)}
                    y={py(b.y)}
                    hot={hot.has(b.node.id)}
                    hottest={b.node.id === hottest?.id && (shareOf(b.node) ?? 0) >= 0.05}
                    matched={matchedSet.has(b.node.id)}
                    noShare={shares.basis === "cost" ? reason(b.node) : null}
                    selected={b.node.id === selected}
                    mark={marks?.get(b.node.id)}
                    tint={tints?.get(b.node.id)}
                    insights={flagged.get(b.node.id)}
                    onSelect={() => select(b.node.id)}
                  />
                );
              })}
              {overlay && boxes.map((b) => <span key={`overlay-${b.node.id}`}>{overlay(b.node, { x: px(b.x), y: py(b.y), w: CARD_W, h: CARD_H })}</span>)}
              {folds.map((f) => (
                <button
                  type="button"
                  key={f.id}
                  className="fold-pill"
                  style={{ left: px(f.x) + CARD_W / 2 - 78, top: py(f.y) + CARD_H / 2 - 14 }}
                  title={t("ui.plan_diagram.fold_title")}
                  onClick={() => {
                    const parent = nodes.find((n) => n.id === f.parent);
                    if (parent) setExpanded((prev) => new Set([...prev, ...parent.children.map((c) => drawn(c, total, keep).node.id)]));
                  }}
                >
                  {t("ui.plan_diagram.cheap_operators", { count: f.count })}
                  {f.share != null && ` · ${percent(f.share)}`}
                </button>
              ))}
            </div>
          </div>
        </div>
        {showMinimap && (
          <DiagramMinimap
            positions={positions}
            scroller={scroller}
            viewport={viewport}
            zoom={zoom}
            selected={selected}
            matched={matchedSet}
            ratio={(node) => lensValue(node).ratio}
          />
        )}
      </div>
      {selectedNode && props.showProps !== false && (
        <NodeDetails
          plan={plan}
          estimates={estimates}
          actual={plan.kind === "actual"}
          node={selectedNode}
          share={shareOf(selectedNode)}
          subtreeShare={shares.statedSubtree.get(selectedNode.id) ?? null}
          noShare={shares.basis === "cost" ? reason(selectedNode) : null}
          insights={flagged.get(selectedNode.id)}
        />
      )}
    </div>
  );
}

function ZoomControls({
  zoom,
  zoomBy,
  fit,
  reset,
  showMinimap,
  onToggleMinimap,
}: ZoomControlsProps & {
  showMinimap?: boolean;
  onToggleMinimap?: () => void;
}) {
  const { t } = useViewer();
  return (
    <span className="zoom">
      <button type="button" className="btn icon ghost" title={t("ui.plan_diagram.zoom_out")} onClick={() => zoomBy(-1)}>
        <Minus size={13} />
      </button>
      <span className="zoom-level">{Math.round(zoom * 100)}%</span>
      <button type="button" className="btn icon ghost" title={t("ui.plan_diagram.zoom_in")} onClick={() => zoomBy(1)}>
        <Plus size={13} />
      </button>
      <button type="button" className="btn icon ghost" title={t("ui.plan_diagram.fit")} onClick={fit}>
        <Scan size={13} />
      </button>
      <button type="button" className="btn icon ghost" title={t("ui.plan_diagram.actual_size")} onClick={reset}>
        <Maximize2 size={12} />
      </button>
      {onToggleMinimap && (
        <button
          type="button"
          className={`btn icon ghost ${showMinimap ? "on" : ""}`}
          aria-pressed={showMinimap}
          title={t("ui.plan_diagram.minimap_toggle")}
          onClick={onToggleMinimap}
        >
          <MapIcon size={12} />
        </button>
      )}
    </span>
  );
}

function PlanCard(props: {
  plan: ViewerPlan;
  node: ViewerNode;
  share: number | null;
  badgeText?: string | null;
  noShare?: string | null;
  x: number;
  y: number;
  hot: boolean;
  hottest: boolean;
  matched?: boolean;
  selected: boolean;
  mark?: Mark;
  insights?: ViewerInsight[];
  tint?: number;
  ownMs?: number;
  estimates: boolean;
  onSelect: () => void;
}) {
  const { duration, predicateLabel, rows, t } = useViewer();
  const { plan, node, x, y, hot, hottest, matched, selected, mark, insights, tint, ownMs, estimates, onSelect, noShare, badgeText } = props;
  const share = props.share ?? 0;
  const mis = node.warnings.includes("misestimate") ? misestimate(plan, node) : null;
  const table = node.object?.split(".").pop();
  const worst = insights?.[0];
  const tip = [
    node.op,
    node.predicate ? predicateLabel("filter", node.predicate) : node.seek_predicate ? predicateLabel("seek", node.seek_predicate) : "",
    estimates && props.share == null ? noShare ?? "" : "",
    ...(insights ?? []).map((i) => `• ${i.title}`),
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <button
      type="button"
      data-node={node.id}
      aria-pressed={selected}
      data-tint={tint}
      className={`plan-card ${selected ? "sel" : ""} ${hot ? "hot" : ""} ${matched ? "match" : ""} ${mark ? `mark-${mark}` : ""} ${worst ? `flag-${worst.severity}` : ""}`}
      style={{
        left: x,
        top: y,
        width: CARD_W,
        height: CARD_H,
        ["--heat" as string]: heat(share),
        ["--share" as string]: `${Math.max(share > 0 ? 3 : 0, Math.min(100, share * 100))}%`,
      }}
      onClick={onSelect}
      title={tip}
      aria-label={[
        table ? t("ui.plan_diagram.card_on", { operator: node.op, table }) : node.op,
        estimates && badgeText != null ? t("ui.plan_diagram.card_share", { share: badgeText }) : "",
        worst ? t("ui.plan_diagram.card_issues", { count: insights!.length }) : "",
      ]
        .filter(Boolean)
        .join(", ")}
    >
      <span className="pc-top">
        <span className="pc-icon">
          <OpIcon node={node} size={14} />
        </span>
        <span className={`pc-op ${compactOp(node.op).length > 13 ? "long" : ""}`} title={node.op}>
          {compactOp(node.op)}
        </span>
        {estimates && (
          <span className="pc-share">
            {hottest && <Flame size={11} color="var(--heat-4)" />}
            {badgeText ?? "-"}
          </span>
        )}
      </span>
      <span className="pc-obj mono">{table ? `${table}${node.index ? ` · ${node.index}` : ""}` : node.detail ?? "\u00a0"}</span>
      <span className="pc-rows">
        {node.act_rows != null ? (
          <>
            {rows(estRowsForRuns(plan, node))} → <b>{rows(node.act_rows)}</b>
            {mis != null && <span className="mis">×{rows(Math.abs(mis))}</span>}
          </>
        ) : estimates && !node.facts.estimated_rows_unavailable ? (
          <>{t("ui.plan_diagram.estimated_rows", { rows: rows(estRows(plan, node)) })}</>
        ) : (
          node.seek_predicate && (
            <span className="muted mono pc-seek" title={node.seek_predicate}>
              {node.seek_predicate}
            </span>
          )
        )}
        {(ownMs ?? node.act_time_ms) != null && <span className="muted"> · {duration(ownMs ?? node.act_time_ms!)}</span>}
        {node.warnings.length > 0 && !worst && <TriangleAlert size={11} color="var(--medium-text)" style={{ marginLeft: 3 }} />}
        {mark && <span className={`pc-mark ${mark}`}>{t(MARK_LABEL[mark])}</span>}
      </span>
      {worst && (
        <span className={`pc-flag ${worst.severity}`} title={insights!.map((i) => i.title).join("\n")}>
          {insights!.length}
        </span>
      )}
    </button>
  );
}
