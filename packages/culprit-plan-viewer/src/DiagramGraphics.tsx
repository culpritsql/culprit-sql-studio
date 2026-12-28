import { useId, type PointerEvent } from "react";
import { CARD_H, CARD_W, compactOperators, px, py, type diagramEdges, type layout } from "./diagram-layout.js";
import { useViewer } from "./host.js";
import { heat } from "./operator-tree.js";
import type { ViewerNode } from "./viewer-plan.js";
import type { useDiagramViewport } from "./use-diagram-viewport.js";

type Positions = ReturnType<typeof layout>;
type Viewport = ReturnType<typeof useDiagramViewport>;

export function DiagramEdges({ positions, edges, maxRows }: {
  positions: Positions;
  edges: ReturnType<typeof diagramEdges>;
  maxRows: number;
}) {
  const { rows, t } = useViewer();
  const { width, height } = positions;
  const arrow = useId();
  const hotArrow = useId();
  const stroke = (r: number) => 1.5 + 4.5 * (Math.log10(r + 1) / Math.log10(maxRows + 1));
  return (
    <svg width={width} height={height} className="diagram-edges" aria-hidden="true">
      <defs>
        <marker id={arrow} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
          <path d="M0,0 L8,4 L0,8 z" className="pd-arrow" />
        </marker>
        <marker id={hotArrow} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
          <path d="M0,0 L8,4 L0,8 z" className="pd-arrow hot" />
        </marker>
      </defs>
      {edges.map((e) => {
        const x1 = px(e.from.x) + CARD_W / 2;
        const y1 = py(e.from.y);
        const x2 = px(e.to.x) + CARD_W / 2;
        const y2 = py(e.to.y) + CARD_H + 3;
        const mid = (y1 + y2) / 2;
        const label = e.rows != null ? t("ui.plan_diagram.edge_rows", { n: e.rows, rows: rows(e.rows) }) : "";
        const via = e.via.length ? t("ui.plan_diagram.via", { operators: compactOperators(e.via) }) : "";
        const text = [label, via].filter(Boolean).join(" · ");
        const w = text.length * 5.9 + 12;
        const preferred = (x1 + x2) / 2 + (x1 <= x2 ? -w - 8 : 8);
        const lx = Math.max(0, Math.min(preferred, width - w));
        return (
          <g key={e.key}>
            <path
              d={`M ${x1} ${y1} C ${x1} ${mid}, ${x2} ${mid}, ${x2} ${y2}`}
              fill="none"
              className={`pd-edge ${e.hot ? "hot" : ""}`}
              strokeWidth={e.rows ? stroke(e.rows) : 1.5}
              strokeDasharray={e.rows != null ? undefined : "4 4"}
              markerEnd={`url(#${e.hot ? hotArrow : arrow})`}
            />
            {text && (
              <g transform={`translate(${lx} ${mid - 9})`} className="edge-pill">
                <rect width={w} height={18} rx={9} />
                <text x={w / 2} y={12.5} textAnchor="middle">
                  {text}
                </text>
              </g>
            )}
          </g>
        );
      })}
    </svg>
  );
}

const MINIMAP_WIDTH = 152;
const MINIMAP_HEIGHT = 104;

export function DiagramMinimap({ positions, scroller, viewport, zoom, selected, matched, ratio }: {
  positions: Positions;
  scroller: Viewport["scroller"];
  viewport: Viewport["viewport"];
  zoom: number;
  selected: number;
  matched: ReadonlySet<number>;
  ratio: (node: ViewerNode) => number | null;
}) {
  const { t } = useViewer();
  const { boxes, width, height } = positions;
  const mmScale = Math.min(MINIMAP_WIDTH / Math.max(1, width), MINIMAP_HEIGHT / Math.max(1, height));
  const mmW = Math.max(64, Math.round(width * mmScale));
  const mmH = Math.max(44, Math.round(height * mmScale));
  const panFromMinimap = (e: PointerEvent<SVGSVGElement>) => {
    const el = scroller.current;
    if (!el) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const worldX = (e.clientX - rect.left) / mmScale;
    const worldY = (e.clientY - rect.top) / mmScale;
    el.scrollLeft = Math.max(0, worldX * zoom - el.clientWidth / 2);
    el.scrollTop = Math.max(0, worldY * zoom - el.clientHeight / 2);
  };
  return (
    <div className="diagram-minimap" aria-label={t("ui.plan_diagram.minimap_label")}>
      <svg
        width={mmW}
        height={mmH}
        viewBox={`0 0 ${mmW} ${mmH}`}
        onPointerDown={(e) => {
          if (e.button !== 0) return;
          e.stopPropagation();
          e.currentTarget.setPointerCapture?.(e.pointerId);
          panFromMinimap(e);
        }}
        onPointerMove={(e) => {
          if (e.buttons === 1 && e.currentTarget.hasPointerCapture(e.pointerId)) panFromMinimap(e);
        }}
      >
        {boxes.map((b) => {
          const lv = ratio(b.node) ?? 0;
          const fill = heat(lv, "var(--border-strong)");
          const isSel = b.node.id === selected;
          const isMatch = matched.has(b.node.id);
          return (
            <rect
              key={b.node.id}
              x={px(b.x) * mmScale}
              y={py(b.y) * mmScale}
              width={Math.max(6, CARD_W * mmScale)}
              height={Math.max(4, CARD_H * mmScale)}
              rx={2}
              fill={fill}
              stroke={isSel ? "var(--focus)" : isMatch ? "var(--brand)" : "none"}
              strokeWidth={isSel || isMatch ? 1.5 : 0}
            />
          );
        })}
        {viewport.clientW > 0 && (
          <rect
            className="mm-viewport"
            x={Math.max(0, (viewport.left / zoom) * mmScale)}
            y={Math.max(0, (viewport.top / zoom) * mmScale)}
            width={Math.min(mmW, (viewport.clientW / zoom) * mmScale)}
            height={Math.min(mmH, (viewport.clientH / zoom) * mmScale)}
            rx={3}
          />
        )}
      </svg>
    </div>
  );
}
