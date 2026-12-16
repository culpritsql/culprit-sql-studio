import { useEffect, useRef, useState } from "react";
import type { Dashboard as DashboardModel } from "../../gen/Dashboard";
import type { DashboardLive } from "../../gen/DashboardLive";
import type { LiveState } from "../../gen/LiveState";
import type { Tile } from "../../gen/Tile";
import { api, type ApiError } from "../../lib/api";
import { when } from "../../lib/format";
import { svgPoint } from "../../lib/svg";
import { t } from "../../lib/i18n";
import { observeResource } from "../../lib/use-resource";
import { openLive } from "../Live";
import { Detail, Frame, metricText, metricValue } from "./Tiles";

/** Sessions are read this often while the dashboard is on screen; never while the window is hidden. */
const REFRESH_MS = 5000;
/** Five minutes of reads for the activity line. */
const HISTORY = Math.round((5 * 60 * 1000) / REFRESH_MS);

export type Sample = { at: number; active: number; blocked: number | null };

export type LiveNow = {
  dashboard: DashboardModel | null;
  state: LiveState | null;
  error: ApiError | null;
  hidden: boolean;
  history: Sample[];
  age: number | null;
};

/** Sessions right now, read every few seconds while the window is visible; never for an engine without sessions. */
export function useLiveNow(connection: string, enabled: boolean, selection: [DashboardModel, string | null] | null, scope: string): LiveNow {
  const [read, setRead] = useState<{ scope: string; selection: typeof selection; view: DashboardLive | null; error: ApiError | null; history: Sample[] } | null>(null);
  const current = read?.scope === scope && read.selection === selection ? read : null;
  const state = current?.view?.live ?? null;
  const error = current?.error ?? current?.view?.error ?? null;
  const [hidden, setHidden] = useState(() => typeof document !== "undefined" && document.hidden);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const onVisibility = () => setHidden(document.hidden);
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);

  useEffect(() => {
    if (hidden) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [hidden]);

  const refusedBinding = useRef<string | null>(null);
  const hasRead = useRef(false);
  hasRead.current = state !== null || error !== null;
  useEffect(() => {
    // The first read always happens, so the tile has something to say; after that, nothing while hidden.
    if (!enabled || !selection || (hidden && hasRead.current)) return;
    const [dashboard, binding] = selection;
    if (!binding || refusedBinding.current === binding) return;
    let retire: (() => void) | undefined;
    let timer: ReturnType<typeof setTimeout>;
    const tick = () => {
      retire?.();
      retire = observeResource(binding, async (key, signal) =>
        (await api(signal)).dashboardLive(connection, dashboard, key), (response) => {
        if (response.status === "error") {
          const { error } = response;
          setRead((old) => ({
            scope, selection, view: null, error,
            history: old?.selection === selection ? old.history : [],
          }));
          if (error.code === "unsupported" || error.code === "invalid_input" || error.code === "not_found") {
            refusedBinding.current = binding;
            return;
          }
        } else {
          const next = response.value;
          const tile = next.dashboard.tiles.find((t) => t.key === "now");
          const active = tile?.metrics.find((m) => m.key === "active")?.value;
          const blocked = tile?.metrics.find((m) => m.key === "blocked")?.value ?? null;
          setRead((old) => {
            const previous = old?.selection === selection ? old.history : [];
            const history = next.live && active != null ? [...previous.slice(-(HISTORY - 1)), { at: Date.now(), active, blocked }] : previous;
            return { scope, selection, view: next, error: null, history };
          });
          if (next.error?.code === "unsupported") return;
        }
        if (!document.hidden) timer = setTimeout(tick, REFRESH_MS);
      });
    };
    tick();
    return () => {
      retire?.();
      clearTimeout(timer);
    };
  }, [connection, hidden, enabled, selection, scope]);

  const age = state ? Math.max(0, Math.round((now - Date.parse(state.taken_at)) / 1000)) : null;
  return { dashboard: current?.view?.dashboard ?? null, state, error, hidden, history: current?.history ?? [], age };
}

export function NowTile({ tile, live, sessions }: { tile: Tile; live: LiveNow; sessions: boolean }) {
  // An engine without sessions (SQLite): the scan's own word on it, with no live read to wait for.
  if (!sessions) return <Frame tile={tile} />;
  const freshness = live.hidden
    ? t("ui.common.paused_while_hidden")
    : live.error && !live.state
      ? t("ui.dashboard.now_tile.read_failed")
      : live.age == null
        ? t("ui.dashboard.now_tile.reading")
        : live.age <= 1
          ? t("ui.common.updated_just_now")
          : t("ui.common.updated_seconds_ago", { seconds: String(live.age) });
  const blocking = tile.items.filter((i) => i.status === "bad");
  const foot = (
    <p className={`dash-live ${live.hidden || (live.error && !live.state) ? "paused" : ""}`} title={live.state ? t("ui.dashboard.now_tile.read_at", { time: when(live.state.taken_at).full }) : undefined}>
      <span className="live-dot" aria-hidden /> {t("ui.common.live_freshness", { freshness })}
    </p>
  );
  if (!live.state && !live.error) {
    return (
      <Frame
        tile={{ ...tile, takeaway: t("ui.dashboard.now_tile.reading_sessions"), status: "info" }}
        foot={foot}
        hero={
          <div className="dash-counts">
            {[t("ui.dashboard.now_tile.running"), t("ui.dashboard.now_tile.blocked"), t("ui.dashboard.now_tile.idle_in_tx")].map((l) => (
              <div key={l} className="dash-count">
                <b className="skeleton dash-count-skeleton" />
                <span>{l}</span>
              </div>
            ))}
          </div>
        }
      />
    );
  }
  if (live.error && tile.status !== "unavailable") {
    return (
      <Frame tile={{ ...tile, status: "unavailable", takeaway: t("ui.dashboard.now_tile.refresh_failed"), detail: null }} foot={foot}>
        <Detail text={live.error.message} />
      </Frame>
    );
  }
  return (
    <Frame
      tile={tile}
      action={blocking.length ? t("ui.dashboard.action.blocking") : t("ui.dashboard.action.sessions")}
      onOpen={() => openLive("sessions")}
      foot={foot}
      hero={tile.status !== "unavailable" && (
          <div className="dash-counts">
            <div className="dash-count">
              <b>{metricText(tile, "active") ?? "0"}</b>
              <span>{t("ui.dashboard.now_tile.running")}</span>
            </div>
            <div className={`dash-count ${metricValue(tile, "blocked") > 0 && (tile.status === "bad" || tile.status === "watch") ? tile.status : ""}`}>
              <b>{metricText(tile, "blocked") ?? "0"}</b>
              <span>{t("ui.dashboard.now_tile.blocked")}</span>
            </div>
            <div className={`dash-count ${metricValue(tile, "long-idle-in-transaction") > 0 ? "watch" : ""}`}>
              <b>{metricText(tile, "idle-in-transaction") ?? "0"}</b>
              <span>{t("ui.dashboard.now_tile.idle_in_tx")}</span>
            </div>
          </div>
      )}
    >
      {tile.status !== "unavailable" && <Activity samples={live.history} />}
    </Frame>
  );
}

/** Running sessions over the last few minutes, blocked ones on top. */
function Activity({ samples }: { samples: Sample[] }) {
  const span = Math.round((HISTORY * REFRESH_MS) / 60000);
  if (samples.length < 2) {
    return (
      <>
        <div className="dash-activity empty" aria-hidden />
        <div className="dash-activity-cap">{t("ui.dashboard.now_tile.sampling", { seconds: String(REFRESH_MS / 1000) })}</div>
      </>
    );
  }
  const w = 200;
  const h = 34;
  const peak = Math.max(2, ...samples.map((s) => s.active)) * 1.25;
  const x = (i: number) => (i / (HISTORY - 1)) * w;
  // The newest read sits at the right edge; history grows leftward as it fills.
  const offset = HISTORY - samples.length;
  const y = (v: number) => h - 2 - (v / peak) * (h - 4);
  const line = (key: "active" | "blocked") => {
    let connected = false;
    return samples
      .map((s, i) => {
        const value = s[key];
        if (value == null) {
          connected = false;
          return "";
        }
        const command = connected ? "L" : "M";
        connected = true;
        return `${command}${svgPoint(x(i + offset), y(value))}`;
      })
      .join("");
  };
  const area = `${line("active")}L${svgPoint(x(HISTORY - 1), h)}L${svgPoint(x(offset), h)}Z`;
  const blocked = samples.some((s) => s.blocked != null && s.blocked > 0);
  const minutes = Math.max(1, Math.round((samples.length * REFRESH_MS) / 60000));
  const filling = offset > 0;
  return (
    <>
      <svg className="dash-activity" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={blocked
        ? t("ui.dashboard.now_tile.activity_blocked", { minutes: String(minutes) })
        : t("ui.dashboard.now_tile.activity", { minutes: String(minutes) })}>
        {/* A baseline across the whole window, dashed where no sample has arrived yet, so a young chart reads as filling. */}
        {filling && <line className="pending" x1={0} x2={x(offset)} y1={h - 0.5} y2={h - 0.5} />}
        <line className="base" x1={x(offset)} x2={w} y1={h - 0.5} y2={h - 0.5} />
        <path className="area" d={area} />
        <path className="line" d={line("active")} />
        {blocked && <path className="blocked" d={line("blocked")} />}
      </svg>
      <div className="dash-activity-cap">
        <span>{filling ? t("ui.dashboard.now_tile.filling", { minutes: String(minutes), span: String(span) }) : t("ui.dashboard.now_tile.last", { span: String(span) })}</span>
        <span>{t("ui.dashboard.now")}</span>
      </div>
    </>
  );
}
