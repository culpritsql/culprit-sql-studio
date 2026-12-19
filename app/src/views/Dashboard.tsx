import { Prose } from "@culpritsql/plan-viewer";
import { GitCompareArrows, Radio } from "lucide-react";
import { lazy, Suspense, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { chartEvents } from "../components/ChangeTimeline";
import { DashboardSkeleton, DEADLOCKS_TILE } from "../components/DashboardSkeleton";
import { MarkButton } from "../components/MarkButton";
import { planFlags, Sparkline, trendNote, WorkloadTrend } from "../components/Trends";
import { queryLookup, type QueryStat } from "../lib/report-workload";
import type { WaitsTab } from "../components/Waits";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import type { Tile } from "../gen/Tile";
import type { TileKey } from "../gen/TileKey";
import type { TileStatus } from "../gen/TileStatus";
import { api } from "../lib/api";
import { can, engineFacts, serverName } from "../lib/engines";
import { useEvents } from "../lib/events";
import { ResourceFailure } from "../components/ResourceFailure";
import { isActionable } from "../lib/findings";
import { ago, duration } from "../lib/format";
import { useHotkeys } from "../lib/hotkeys";
import { t, useLanguage } from "../lib/i18n";
import { useResource } from "../lib/use-resource";
import { figures } from "../lib/rates";
import { changeRequest, setState, useDismissals, useStore } from "../lib/store";
import { waitColor } from "../lib/waits";
import { hasNativeTerminationHistory } from "./health-evidence";
import { NowTile, useLiveNow } from "./dashboard/NowTile";
import {
  DeadlocksTile,
  Detail,
  Fix,
  Frame,
  HeadlineTile,
  HealthTile,
  IndexesTile,
  metricValue,
  openFinding,
  openQuery,
  PlansTile,
  QueryHistoryFrame,
  queryLabel,
  severityOf,
  SignalsTile,
  StatisticsTile,
} from "./dashboard/Tiles";
import { compareSince } from "./Overview";

const WaitsPanel = lazy(() => import("./ReportWaits"));

/**
 * One database at a glance: fourteen tiles, each a plain sentence, a small honest picture and a door to the view that
 * explains it. Composed from the latest scan by the same code as `culprit dashboard`; sessions are read live.
 */
export default function Dashboard({ report, connection }: { report: Report; connection: ConnectionInfo }) {
  const windowMinutes = useStore((s) => s.windowMinutes);
  const scanning = useStore((s) => s.report.status === "ready" && s.report.scanning);
  const language = useLanguage();
  const [waits, setWaits] = useState<{ tab: WaitsTab; category?: string } | null>(null);
  const scope = JSON.stringify([connection.name, connection.engine, windowMinutes, report.snapshot.id, language]);
  const loaded = useResource(scope, async (_, signal) =>
    (await api(signal)).dashboard(connection.name, windowMinutes, report.snapshot.id));
  const selected = loaded.status === "ready" ? loaded.value : null;
  const live = useLiveNow(connection.name, can(connection.engine, "sessions"), selected, scope);
  const gridRef = useRef<HTMLDivElement>(null);

  const model = live.dashboard ?? selected?.[0];

  // From nowhere in particular, j or ↓ steps into the grid; inside it, the grid's own keys take over.
  const enter = () => {
    if (document.activeElement && document.activeElement !== document.body) return;
    gridRef.current?.querySelector<HTMLElement>("[data-tile]")?.focus();
  };
  const periods = can(connection.engine, "periods");
  useHotkeys({ ...(periods ? { v: () => setState({ view: "overview", changes: changeRequest() }) } : {}), j: enter, ArrowDown: enter }, !waits);

  if (loaded.status === "error") {
    return (
      <div className="empty">
        <h3>{t("ui.dashboard.failed")}</h3>
        <p>
          <Prose text={loaded.error.message} />
        </p>
        {loaded.error.hint && (
          <p className="muted">
            <Prose text={loaded.error.hint} />
          </p>
        )}
        <button type="button" className="btn" onClick={loaded.reload}>{t("ui.common.try_again")}</button>
        <button type="button" className="btn" onClick={() => setState({ view: "overview" })}>
          {t("ui.dashboard.open_findings")}
        </button>
      </div>
    );
  }
  if (!model) return <DashboardSkeleton />;

  engineFacts(model.engine);
  const hasTerminations = hasNativeTerminationHistory(report.snapshot);
  const { tiles, headline, attention: keys } = model;
  // The dashboard is built by this build's Rust, with every tile (crates/culprit-checks/tests/dashboard.rs).
  const tile = (key: TileKey): Tile => {
    const found = tiles.find((t) => t.key === key);
    if (!found) throw new Error(`The dashboard has no ${key} tile.`);
    return found;
  };
  const noWorkload = !report.snapshot.workload;
  const worst: TileStatus = keys[0] ? tile(keys[0]).status : "good";
  const focusTile = (key: TileKey) => gridRef.current?.querySelector<HTMLElement>(`[data-tile="${key}"]`)?.focus();
  const openWaits = (tab: WaitsTab, category?: string) => setWaits({ tab, category });

  const onGridKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest("input, textarea, select, [contenteditable=true]")) return;
    const all = [...(gridRef.current?.querySelectorAll<HTMLElement>("[data-tile]") ?? [])];
    const from = target.closest<HTMLElement>("[data-tile]");
    const next = nextTile(all, from, e.key);
    if (next) {
      e.preventDefault();
      next.focus();
    }
  };

  return (
    <div className="dash" onKeyDown={onGridKey}>
      <header className="dash-head">
        <div className="dash-headline">
          <span className={`dash-pulse ${worst}`} aria-hidden />
          <h2>{headline}</h2>
        </div>
        <div className="dash-sub">
          {keys.length > 0 && (
            <div className="dash-attn" role="group" aria-label={t("ui.dashboard.needs_a_look")}>
              {keys.map((k) => (
                <button type="button" key={k} className={`dash-chip ${tile(k).status}`} onClick={() => focusTile(k)} title={tile(k).takeaway}>
                  <i aria-hidden /> {tile(k).title}
                </button>
              ))}
            </div>
          )}
          <span className="dash-meta">
            {model.coverage ? `${model.coverage} · ` : ""}
            {t("ui.dashboard.scanned", { ago: ago(model.taken_at) })}
            {scanning ? ` · ${t("ui.dashboard.scanning")}` : ""}
          </span>
        </div>
      </header>

      <HeadlineTile.Provider value={keys[0] ?? null}>
      <div className={`dash-grid ${noWorkload ? "no-workload" : ""}`} ref={gridRef}>
        <DbTimeTile tile={tile("db-time")} report={report} />
        <FindingsTile tile={tile("findings")} report={report} />
        <TopQueriesTile tile={tile("top-queries")} report={report} />
        <WaitsTile tile={tile("waits")} onOpen={openWaits} sample={can(connection.engine, "wait_sample")} />
        <NowTile tile={tile("now")} live={live} sessions={!!selected?.[1] && can(connection.engine, "sessions")} />
        <HealthTile tile={tile("health")} onOpen={() => openWaits("health")} />
        <DeadlocksTile tile={tile(DEADLOCKS_TILE)} report={report} />
        <IndexesTile tile={tile("indexes")} />
        <PlansTile tile={tile("plans")} report={report} />
        <SignalsTile tile={tile("storage")} action={t("ui.dashboard.action.storage")} onOpen={() => openWaits("health")} />
        <SignalsTile tile={tile("connections")} action={t("ui.dashboard.action.all_signals")} onOpen={() => openWaits("health")} />
        <SignalsTile tile={tile("replication")} action={t("ui.dashboard.action.replication")} onOpen={() => openWaits("health")} />
        <SignalsTile
          tile={tile("failures")}
          report={report}
          action={hasTerminations ? t("ui.dashboard.action.terminations") : t("ui.common.view.findings")}
          onOpen={() => hasTerminations ? openWaits("health") : setState({ view: "overview" })}
          onRow={(item) => hasTerminations ? openWaits("health") : item.query_id ? openQuery(item.query_id) : setState({ view: "overview" })}
        />
        <StatisticsTile tile={tile("statistics")} report={report} />
      </div>
      </HeadlineTile.Provider>

      {waits && (
        <Suspense fallback={null}>
          <WaitsPanel report={report} initialTab={waits.tab} initialCategory={waits.category} onClose={() => setWaits(null)} />
        </Suspense>
      )}
    </div>
  );
}

/** Arrow keys move to the nearest tile in that direction; j/k and Home/End walk them in reading order. */
function nextTile(all: HTMLElement[], from: HTMLElement | null, key: string): HTMLElement | null {
  if (all.length === 0) return null;
  if (!from) return ["ArrowDown", "ArrowRight", "j", "Home"].includes(key) ? all[0]! : key === "End" ? all[all.length - 1]! : null;
  const index = all.indexOf(from);
  if (key === "j") return all[Math.min(all.length - 1, index + 1)]!;
  if (key === "k") return all[Math.max(0, index - 1)]!;
  if (key === "Home") return all[0]!;
  if (key === "End") return all[all.length - 1]!;
  const dir = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[key];
  if (!dir) return null;
  const a = from.getBoundingClientRect();
  const ax = a.left + a.width / 2;
  const ay = a.top + a.height / 2;
  let best: HTMLElement | null = null;
  let bestScore = Infinity;
  for (const el of all) {
    if (el === from) continue;
    const b = el.getBoundingClientRect();
    const dx = b.left + b.width / 2 - ax;
    const dy = b.top + b.height / 2 - ay;
    const along = dx * dir[0]! + dy * dir[1]!;
    if (along <= 4) continue;
    // Straight ahead beats diagonal: sideways distance counts double.
    const across = Math.abs(dx * dir[1]! + dy * dir[0]!);
    const score = along + across * 2;
    if (score < bestScore) {
      bestScore = score;
      best = el;
    }
  }
  return best;
}

// ───────── database time ─────────

function DbTimeTile({ tile, report }: { tile: Tile; report: Report }) {
  const w = report.snapshot.workload;
  const byId = useMemo(() => queryLookup(w?.queries), [w]);
  const compare = () => setState({ view: "overview", changes: changeRequest() });
  // The same change lane as Findings' chart: marks, schema and settings changes, restarts, cloud throttling.
  const end = w?.timeline ? Date.parse(w.timeline.end) : Date.now();
  const start = w?.timeline?.starts[0] ? Date.parse(w.timeline.starts[0]) : NaN;
  const { log, error, retry } = useEvents(w?.timeline ? report.snapshot.connection : null, start, end, report.snapshot.id);
  const events = useMemo(
    () =>
      chartEvents(log?.events ?? [], (r) =>
        setState({
          view: "overview",
          changes: r.to
            ? changeRequest({ recent_start: new Date(r.from).toISOString(), recent_end: new Date(r.to).toISOString() })
            : changeRequest({ since: new Date(r.from).toISOString() }),
        }),
      ),
    [log],
  );
  if (!w || tile.status === "unavailable") return <QueryHistoryFrame tile={tile} report={report} />;
  // SQLite keeps no history: a query log is one period, with nothing to compare it to.
  const periods = can(report.snapshot.server.engine, "periods");
  const flags = planFlags(w, compareSince);
  const hasTrend = !!w.timeline && w.timeline.starts.length >= 2;
  // The tile's numbers first. The period they cover is in the sentence, so it isn't a number of its own.
  const stats = tile.metrics.filter((m) => m.key !== "window-hours");
  return (
    <Frame
      tile={tile}
      action={periods ? t("ui.dashboard.action.what_changed") : undefined}
      onOpen={periods ? compare : undefined}
      foot={tile.items.length > 0 || !hasTrend ? null : undefined}
      hero={stats.length > 0 && (
        <div className="dash-stats">
          {stats.map((m) => (
            <div key={m.key} className="dash-stat">
              <b>{m.text}</b>
              <span>{m.label}</span>
            </div>
          ))}
        </div>
      )}
    >
      {hasTrend && w.timeline ? (
        <div className="dash-chart" data-own-click>
          <ResourceFailure error={error} retry={retry} />
          <WorkloadTrend
            timeline={w.timeline}
            windowStart={w.window_start}
            flags={flags}
            onSelect={(range) =>
              setState({
                view: "overview",
                changes: changeRequest({ recent_start: new Date(range.from).toISOString(), recent_end: new Date(range.to).toISOString() }),
              })
            }
            onCompare={compare}
            events={events}
            actions={<MarkButton connection={report.snapshot.connection} />}
          />
        </div>
      ) : (
        // Where the chart will be: why there's none yet, in the chart's place, so every engine's tile has the same shape.
        <div className="dash-chart-empty">
          <p>
            <Prose
              text={tile.detail ??
                (periods
                  ? (trendNote(w) ?? t("ui.dashboard.db_time.no_trend"))
                  : t("ui.dashboard.db_time.no_history", { server: serverName(report.snapshot.server.engine) }))}
            />
          </p>
          {periods && (
            <button type="button" className="btn small" onClick={compare} title={t("ui.common.compare_periods", { key: "V" })}>
              <GitCompareArrows size={12} /> {t("ui.common.what_changed")}
            </button>
          )}
        </div>
      )}
      {tile.items.length > 0 && (
        <ul className="dash-rows compact">
          {tile.items.slice(0, 2).map((item) => (
            <li key={item.id + item.query_id}>
              <button type="button" className="dash-row" disabled={!byId(item.query_id)} onClick={() => item.query_id && openQuery(item.query_id, "history")} title={t("ui.dashboard.db_time.plan_history")}>
                <i className="dash-flag" aria-hidden />
                <span className="dash-row-label">
                  {queryLabel(item, byId(item.query_id))} <span className="muted">{item.at ? t("ui.dashboard.db_time.switched_ago", { ago: ago(item.at) }) : t("ui.dashboard.db_time.switched")}</span>
                </span>
                <span className="dash-row-value">{item.value}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Frame>
  );
}

// ───────── findings ─────────

function FindingsTile({ tile, report }: { tile: Tile; report: Report }) {
  // Findings you dismissed stay out of the tile, as they do in the list; the takeaway still describes the whole scan.
  const { dismissed } = useDismissals(report);
  const hidden = report.findings.filter((f) => isActionable(f) && dismissed.has(f.id)).length;
  const open = report.findings.filter((f) => isActionable(f) && !dismissed.has(f.id));
  const counts = (["high", "medium", "low"] as const).map((s) => ({
    s,
    n: hidden > 0 ? open.filter((f) => f.severity === s).length : metricValue(tile, s),
  }));
  const total = counts.reduce((a, c) => a + c.n, 0);
  const rows: { id: string; label: string; value: string | null; status: TileStatus | null }[] =
    hidden > 0
      ? open.slice(0, 3).map((f) => ({
          id: f.id,
          label: f.title,
          value: f.impact.label,
          status: f.severity === "high" ? "bad" : f.severity === "medium" ? "watch" : "info",
        }))
      : tile.items.map((i) => ({ id: i.id, label: i.label, value: i.value, status: i.status }));
  return (
    <Frame tile={tile} action={t("ui.dashboard.action.all_findings")} onOpen={() => setState({ view: "overview", changes: null })} hero={total > 0 && (
        <div className="dash-sevbar" role="img" aria-label={counts.map((c) => t("ui.dashboard.findings.severity_count", { severity: c.s, n: c.n, count: String(c.n) })).join(", ")}>
          <div className="dash-sevbar-track">
            {counts.map((c) => (c.n > 0 ? <span key={c.s} className={c.s} style={{ flexGrow: c.n }} /> : null))}
          </div>
          <div className="dash-sevbar-legend">
            {counts.map((c) => (
              <span key={c.s} className={c.n === 0 ? "zero" : ""}>
                <i className={`sev ${c.s}`} /> {t("ui.dashboard.findings.severity_count", { severity: c.s, n: c.n, count: String(c.n) })}
              </span>
            ))}
          </div>
        </div>
      )}>
      {rows.length > 0 && (
        <ul className="dash-rows">
          {rows.map((item) => (
            <li key={item.id}>
              <button type="button" className="dash-row two-line" onClick={() => openFinding(item.id)}>
                <span className={`sev ${severityOf(item.status)}`} aria-hidden />
                <span className="dash-row-stack">
                  <span className="dash-row-label clamp">{item.label}</span>
                  <span className="dash-row-meta">{item.value}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {hidden > 0 && <Detail text={t("ui.dashboard.findings.dismissed", { n: hidden, count: String(hidden) })} />}
    </Frame>
  );
}

// ───────── top queries ─────────

/** "2.5 ms per run over 89 hours of Culprit's scans": a statement's average as the report states it (`figures`). */
function perRun(report: Report, q: QueryStat): string {
  const f = figures(report, q);
  return f.over
    ? t("ui.dashboard.top_queries.per_run_over", { duration: duration(f.mean), over: f.over })
    : t("ui.dashboard.top_queries.per_run", { duration: duration(f.mean) });
}

function TopQueriesTile({ tile, report }: { tile: Tile; report: Report }) {
  const w = report.snapshot.workload;
  const byId = useMemo(() => queryLookup(w?.queries), [w]);
  if (!w || tile.status === "unavailable") return <QueryHistoryFrame tile={tile} report={report} />;
  const top = tile.items[0]?.query_id;
  return (
    <Frame tile={tile} action={t("ui.dashboard.action.all_queries")} onOpen={() => (top ? openQuery(top) : setState({ view: "queries" }))}>
      <ul className="dash-rows">
        {tile.items.map((item) => {
          const q = byId(item.query_id);
          return (
            <li key={item.id}>
              <button type="button" className="dash-row query" disabled={!q} onClick={() => q && openQuery(q.id)} title={q?.text.slice(0, 400)}>
                <span className="dash-row-label">{queryLabel(item, q)}</span>
                {q && w.timeline && <Sparkline query={q} timeline={w.timeline} />}
                <span className="dash-share" aria-hidden>
                  <span style={{ width: `${Math.max(3, (item.share ?? 0) * 100)}%` }} />
                </span>
                <span className="dash-row-value" title={q ? perRun(report, q) : undefined}>
                  {item.value}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </Frame>
  );
}

// ───────── waits ─────────

function WaitsTile({ tile, onOpen, sample }: { tile: Tile; onOpen: (tab: WaitsTab, category?: string) => void; sample: boolean }) {
  if (tile.status === "unavailable" && !sample) {
    return <Frame tile={tile}>{tile.fix_sql && <Fix sql={tile.fix_sql} />}</Frame>;
  }
  if (tile.status === "unavailable") {
    return (
      <Frame tile={tile} action={t("ui.dashboard.action.sample_now")} onOpen={() => onOpen("now")}>
        <div className="dash-actions">
          <button type="button" className="btn small" onClick={() => onOpen("now")}>
            <Radio size={12} /> {t("ui.dashboard.waits.sample")}
          </button>
        </div>
        {tile.fix_sql && <Fix sql={tile.fix_sql} />}
      </Frame>
    );
  }
  const items = tile.items;
  const top = items.find((i) => i.id !== "other") ?? items[0];
  return (
    <Frame tile={tile} action={tile.title} onOpen={() => onOpen("waits", top?.id)}>
      <div className="dash-stack" role="img" aria-label={items.map((i) => `${i.label} ${i.value}`).join(", ")}>
        {items.map((i) => (
          // biome-ignore lint/a11y/useKeyWithClickEvents: a pointer shortcut; each part is also a button in the list below
          <span
            key={i.id}
            style={{ flexGrow: Math.max(i.share ?? 0, 0.004), background: waitColor(i.id) }}
            title={`${i.label} · ${i.value}`}
            data-own-click
            onClick={() => onOpen("waits", i.id)}
          />
        ))}
      </div>
      <ul className="dash-legend">
        {items.slice(0, 6).map((i) => (
          <li key={i.id}>
            <button type="button" onClick={() => onOpen("waits", i.id)}>
              <i style={{ background: waitColor(i.id) }} aria-hidden />
              <span className="dash-legend-label">{i.label}</span>
              <span className="dash-row-value">{i.value}</span>
            </button>
          </li>
        ))}
      </ul>
    </Frame>
  );
}
