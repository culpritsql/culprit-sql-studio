import { ChevronRight } from "lucide-react";
import type { KeyboardEvent } from "react";
import type { Report } from "../gen/Report";
import type { Signal } from "../gen/Signal";
import type { WaitsReport } from "../gen/WaitsReport";
import { percent } from "../lib/format";
import type { ResourceState } from "../lib/use-resource";
import { signalValue, useWaits, waitColor } from "../lib/waits";
import { can, waitHistoryExplanation } from "../lib/engines";
import { t } from "../lib/i18n";

/** Which part of the waits panel to open. */
export type WaitsTab = "waits" | "now" | "health";
export type OpenWaits = (tab: WaitsTab, category?: string) => void;

/** Short names for the legend under the bar, where space is tight. */
const SHORT: Record<string, () => string> = {
  cpu: () => t("ui.waits.short.cpu"),
  io: () => t("ui.waits.short.io"),
  rows: () => t("ui.waits.short.rows"),
  lock: () => t("ui.waits.short.lock"),
  latch: () => t("ui.waits.short.latch"),
  log: () => t("ui.waits.short.log"),
  network: () => t("ui.waits.short.network"),
  parallelism: () => t("ui.waits.short.parallelism"),
  memory: () => t("ui.waits.short.memory"),
  compilation: () => t("ui.waits.short.compilation"),
  other: () => t("ui.waits.short.other"),
};

/** A category's short name, or its full one where it has none. */
const short = (key: string, label: string) => SHORT[key]?.() ?? label;

function activate(e: KeyboardEvent, run: () => void) {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    run();
  }
}

/** The Overview's "Where time goes" card, over the same report as the panel it opens. */
export function WaitsVital({ report, onOpen }: { report: Report; onOpen: OpenWaits }) {
  return <WaitsCard server={report.snapshot.server} waits={useWaits(report)} onOpen={onOpen} />;
}

/**
 * The biggest category, a bar you can click by segment, and a legend. It keeps its place on every engine; when the scan
 * recorded no waits it offers a live sample instead.
 */
export function WaitsCard({ server: { engine, product }, waits, onOpen }: {
  server: Report["snapshot"]["server"]; waits: ResourceState<WaitsReport | null>; onOpen: OpenWaits;
}) {
  if (waits.status !== "ready") {
    return (
      <div className="vital waits-vital" aria-busy={waits.status === "loading"}>
        <div className="label">{t("ui.waits.where_time_goes")}</div>
        <div className="value muted">—</div>
        {waits.status === "error" ? <div className="hint">{waits.error.message}</div> : (
          <><div className="waits-bar" aria-hidden /><div className="waits-legend">{"\u00a0"}</div></>
        )}
      </div>
    );
  }
  const activity = waits.value?.activity;
  if (activity) {
    const { categories, period } = activity;
    const top = categories[0];
    return <div className="vital waits-vital" role="button" tabIndex={0} onClick={() => onOpen("waits", top?.key)} onKeyDown={(e) => activate(e, () => onOpen("waits", top?.key))} title={t("ui.waits.activity_title")}>
      <div className="label">{t("ui.waits.recorded_activity")}</div><div className="value waits-value">{top?.label ?? t("ui.waits.no_samples")}</div>
      <div className="waits-bar" aria-hidden>{categories.map((c) => <span key={c.key} style={{ flexGrow: c.share, background: waitColor(c.key) }} />)}</div>
      <div className="hint">{top ? t("ui.waits.sample_weight", { share: percent(top.share) }) : t("ui.waits.sampling_may_miss")}{period.partial && ` · ${t("ui.waits.partial_read")}`}</div>
    </div>;
  }
  const categories = waits.value?.categories ?? [];
  const top = categories[0];
  if (!top && !can(engine, "wait_sample")) {
    const explanation = waitHistoryExplanation(engine, product);
    return (
      <div className="vital waits-vital" title={explanation}>
        <div className="label">{t("ui.waits.where_time_goes")}</div>
        <div className="value muted">{t("ui.waits.not_recorded")}</div>
        <div className="hint">{explanation}</div>
      </div>
    );
  }
  if (!top) {
    return (
      <div className="vital waits-vital" role="button" tabIndex={0} onClick={() => onOpen("now")} onKeyDown={(e) => activate(e, () => onOpen("now"))} title={t("ui.waits.sample_title")}>
        <div className="label">{t("ui.waits.where_time_goes")}</div>
        <div className="value muted">{t("ui.waits.not_tracked")}</div>
        <div className="hint waits-cta">
          {t("ui.waits.sample_now")} <ChevronRight size={11} />
        </div>
      </div>
    );
  }
  return (
    <div className="vital waits-vital" role="button" tabIndex={0} onClick={() => onOpen("waits", top.key)} onKeyDown={(e) => activate(e, () => onOpen("waits", top.key))} title={t("ui.waits.see_title")}>
      <div className="label">{t("ui.waits.where_time_goes")}</div>
      <div className="value waits-value" title={t("ui.waits.top_title", { category: top.label, share: percent(top.share) })}>
        <span className="full">{top.label}</span>
        <span className="short">{short(top.key, top.label)}</span>
      </div>
      <div className="waits-bar" aria-hidden>
        {categories.map((w) => (
          // biome-ignore lint/a11y/useKeyWithClickEvents: a pointer shortcut in an aria-hidden bar; the card opens the same view from the keyboard
          <span
            key={w.key}
            title={`${w.label} · ${percent(w.share)}`}
            style={{ flexGrow: w.share, background: waitColor(w.key) }}
            onClick={(e) => {
              e.stopPropagation();
              onOpen("waits", w.key);
            }}
          />
        ))}
      </div>
      <div className="waits-legend">
        {categories.slice(0, 3).map((w) => (
          <span key={w.key}>
            <i style={{ background: waitColor(w.key) }} />
            {short(w.key, w.label)} {percent(w.share)}
          </span>
        ))}
      </div>
    </div>
  );
}

const RANK: Record<Signal["status"], number> = { bad: 0, watch: 1, info: 2, good: 3 };

/** One calm line under the vitals: the signals that need a look, or a note that all is well. */
export function HealthLine({ report, onOpen, nodeSummary }: { report: Report; onOpen: OpenWaits; nodeSummary?: "available" | "unavailable" | null }) {
  const signals = report.snapshot.pressure?.signals ?? [];
  if (signals.length === 0 && !nodeSummary) return null;
  const notable = signals.filter((s) => s.status === "bad" || s.status === "watch").sort((a, b) => RANK[a.status] - RANK[b.status]);
  const graded = signals.filter((s) => s.status !== "info").length;
  return (
    <div className="health-line">
      <span className="health-line-label">{t("ui.waits.health")}</span>
      {notable.length === 0 ? (
        <span className="health-pill">
          <i className={`sig-dot ${graded > 0 ? "good" : "info"}`} /> {graded > 0 ? t("ui.waits.healthy_signals", { count: graded }) : signals.length === 0 ? nodeSummary === "available" ? t("ui.waits.node_observations") : t("ui.waits.node_unavailable") : t("ui.waits.no_verdict")}
        </span>
      ) : (
        notable.slice(0, 1).map((s) => (
          <button type="button" key={s.key} className="health-pill" onClick={() => onOpen("health")} title={`${s.label}: ${signalValue(s)}${s.healthy ? ` (${s.healthy.text})` : ""}`}>
            <i className={`sig-dot ${s.status}`} />
            <span className="health-pill-label">{s.label}</span> <b>{signalValue(s)}</b>
          </button>
        ))
      )}
      <span className="spacer" />
      <button type="button" className="health-more" onClick={() => onOpen("health")}>
        {notable.length > 1 ? `${t("ui.waits.more_signals", { count: String(notable.length - 1) })} · ` : ""}{t("ui.waits.all_signals")} <ChevronRight size={12} />
      </button>
    </div>
  );
}
