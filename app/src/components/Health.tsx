import { useState, type MouseEvent, type ReactNode } from "react";
import type { Engine } from "../gen/Engine";
import type { OpenTransaction } from "../gen/OpenTransaction";
import type { Pressure } from "../gen/Pressure";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { Signal } from "../gen/Signal";
import type { SignalStatus } from "../gen/SignalStatus";
import { evidencePresentation } from "../lib/engines";
import { dateFormat, duration, percent, percentValue } from "../lib/format";
import { findingStatus, transactionState, worstFinding } from "../lib/health";
import { t } from "../lib/i18n";
import { tx } from "../lib/message-parts";
import { sectionBody } from "../lib/report-sections";
import { svgPoint } from "../lib/svg";
import { isHistoricalSignalScope } from "../lib/waits";
import { Replication, StorageLatency } from "./BeyondTime";
import { HealthEvidence, type HealthPresentation, hasSharedEvidence, hasSharedReadIssue, readSharedHealth } from "./HealthEvidence";
import { IncidentHistoryImport } from "./IncidentHistory";
import { portableSections } from "./ReportSections";
import { SignalTile } from "./SignalTile";
import { InfoTip } from "./ui/InfoTip";
import "./health.css";

type ResourceSample = Snapshot["resources"][number];

const RANK: Record<Signal["status"], number> = { bad: 0, watch: 1, good: 2, info: 3 };

function OpenTransactionCard({ txn, status }: { txn: OpenTransaction; status: SignalStatus }) {
  // A replication slot has no start time: how far it holds the horizon back is what tells.
  const slot = txn.holder === "replication-slot";
  const session = <b>{txn.session}</b>;
  const long = status === "bad" || status === "watch";
  return (
    <div className={`open-txn ${long ? "long" : ""}`}>
      <i className={`sig-dot ${status}`} />
      <div>
        <div className="open-txn-title">
          {slot
            ? txn.xid_age == null
              ? tx("ui.health.slot_holds_unknown", { cleanup: txn.catalog_only ? "catalog" : "all" }, { slot: session })
              : tx("ui.health.slot_holds", { cleanup: txn.catalog_only ? "catalog" : "all", count: Math.round(txn.xid_age) }, { slot: session })
            : txn.holder === "prepared-transaction"
              ? tx("ui.health.oldest_prepared", { duration: duration(txn.seconds * 1000) }, { session })
              : tx("ui.health.oldest_open", { duration: duration(txn.seconds * 1000) }, { session })}
          {transactionState(txn) ? ` · ${transactionState(txn)}` : ""}
        </div>
        <div className="open-txn-meta">
          {txn.program ? `${t("ui.health.from_program", { program: txn.program })} ` : ""}
          {txn.held_bytes ? `${t("ui.health.version_store", { mb: String(Math.round(txn.held_bytes / 1024 / 1024)) })} ` : ""}
          {long ? t("ui.health.see_finding") : t("ui.health.recorded")}
        </div>
      </div>
    </div>
  );
}

export type HealthTabProps = {
  pressure: Pressure | null;
  resources: ResourceSample[];
  report: Report;
  engineLabel: string;
  engine?: Engine;
  /** What the cloud measured for this server, drawn with the charts above the evidence. */
  cloud?: ReactNode;
};

/**
 * The Health tab, most useful first: the signals, the graded summaries (open transaction, storage, replication), the
 * charts, then every source of evidence as one folded row, grouped by the question it answers.
 */
export function HealthTab({ pressure, resources, report, engineLabel, engine, cloud, presentation }: HealthTabProps & { presentation: HealthPresentation }) {
  const signals = [...(pressure?.signals ?? [])].sort((a, b) => RANK[a.status] - RANK[b.status]);
  const health = readSharedHealth(report, pressure, presentation);
  const hasEvidence = hasSharedEvidence(health)
    || Boolean(presentation.lead)
    || presentation.hasEvidence
    || portableSections(report).length > 0
    || Boolean(sectionBody(report, "shared", "replication"));
  const hasReadIssue = hasSharedReadIssue(health) || presentation.hasReadIssue;
  if (!signals.length && !resources.length && !hasEvidence && !hasReadIssue) {
    const targetEngine = engine ?? report.snapshot.server?.engine;
    return (
      <div className="health-tab">
        <div className="waits-empty">
          <h3>{t("ui.health.empty")}</h3>
          <p>{targetEngine ? t(evidencePresentation(targetEngine).health_empty) : ""}</p>
        </div>
        {cloud}
        <IncidentHistoryImport key={`incident-history:${report.snapshot.connection}`} />
      </div>
    );
  }
  return (
    <div className="health-tab">
      {signals.length > 0 && <HealthSignals signals={signals} uptimeHours={pressure?.uptime_hours ?? null} engineLabel={engineLabel} />}
      {report.snapshot.server?.platform === "azure-sql-database" && !signals.some((s) => s.key === "cpu-use") && (
        <p className="muted health-note">{t("ui.health.cpu_unmeasured")}</p>
      )}
      {pressure?.oldest_transaction && <OpenTransactionCard txn={pressure.oldest_transaction} status={findingStatus(worstFinding(report, (f) => f.facts?.signal_slot === "held-cleanup"))} />}
      {engine && <StorageLatency files={pressure?.files ?? []} engine={engine} report={report} />}
      <Replication replicas={pressure?.replicas ?? []} report={report} />
      {presentation.lead}
      {resources.length >= 4 && <ResourceCharts samples={resources} signals={signals} />}
      {cloud}
      <HealthEvidence health={health} report={report} panels={presentation.panels} sectionGroups={presentation.sectionGroups} />
      <IncidentHistoryImport key={`incident-history:${report.snapshot.connection}`} />
    </div>
  );
}

/** The signal grid, worst first, under one short line; how they were measured is in the ⓘ, past totals in a fold. */
function HealthSignals({ signals, uptimeHours, engineLabel }: { signals: Signal[]; uptimeHours: number | null; engineLabel: string }) {
  const current = signals.filter((s) => !isHistoricalSignalScope(s.scope));
  const historical = signals.filter((s) => isHistoricalSignalScope(s.scope));
  const showUptime = uptimeHours != null && signals.some((s) => s.scope === "since-startup") && !signals.some((s) => s.scope === "cumulative");
  const method = [
    t("ui.health.intro"),
    showUptime ? t("ui.health.since_start", { duration: duration(uptimeHours * 3_600_000), engine: engineLabel }) : null,
    t("ui.health.coverage"),
  ].filter(Boolean).join(" ");
  return (
    <section className="health-signals" aria-label={t("ui.health.signals")}>
      <div className="health-lead">
        {t("ui.health.lead")} <InfoTip text={method} label={t("ui.common.how_measured")} />
      </div>
      <div className="signal-grid">
        {current.map((s) => <SignalTile key={s.key} signal={s} />)}
      </div>
      {historical.length > 0 && (
        <details className="historical-signals">
          <summary title={t("ui.health.historical_note")}>{t("ui.health.historical")}</summary>
          <div className="signal-grid">
            {historical.map((s) => <SignalTile key={s.key} signal={s} />)}
          </div>
        </details>
      )}
    </section>
  );
}

// ── resource limits (Azure SQL Database) ───────────────────────────────────────────────────────────

const VW = 600;
const VH = 120;

type Pick = (s: ResourceSample) => number | null;

/** The tier's limits charted, each with the signal that grades it. */
function dimensions(samples: ResourceSample[]): { key: string; signalKey: string; label: string; qualification?: string; pick: Pick }[] {
  const ioLabels: Record<ResourceSample["data_io_accounting"], { label: string; qualification: string }> = {
    "data-files": { label: t("core.resource_io.data_files.label"), qualification: t("core.resource_io.data_files.meaning") },
    "compute-local-ssd": { label: t("core.resource_io.compute_local_ssd.label"), qualification: t("core.resource_io.compute_local_ssd.meaning") },
    unknown: { label: t("core.resource_io.unknown.label"), qualification: t("core.resource_io.unknown.meaning") },
  };
  // Group only the already typed source facts. The browser neither identifies a deployment nor pools different
  // accounting bases. Unknown remains its own series, including pool samples without native pool qualification.
  const bases = [...new Set(samples.filter((sample) => sample.data_io_pct !== null).map((sample) => sample.data_io_accounting))];
  const io = bases.map((basis) => ({ key: `data-io:${basis}`, signalKey: bases.length === 1 ? "data-io" : "", ...ioLabels[basis], pick: (sample: ResourceSample) => sample.data_io_accounting === basis ? sample.data_io_pct : null }));
  return [
    { key: "log-write-use", signalKey: "log-write-use", label: t("ui.health.dimension.log_writes"), pick: (s) => s.log_write_pct },
    { key: "cpu-use", signalKey: "cpu-use", label: t("ui.health.dimension.cpu"), pick: (s) => s.cpu_pct },
    ...io,
    { key: "workers-use", signalKey: "workers-use", label: t("ui.health.dimension.workers"), pick: (s) => s.workers_pct },
  ];
}

const timeFmt = () => dateFormat({ timeZone: "UTC", hour: "2-digit", minute: "2-digit", hour12: false });

export function ResourceCharts({ samples, signals }: { samples: ResourceSample[]; signals: Signal[] }) {
  const times = samples.map((s) => Date.parse(s.at));
  const limit = signals.find((s) => s.limit)?.limit;
  const method = [t("ui.health.limits_method"), limit ? t("ui.health.limits_line", { limit: percentValue(limit.from) }) : null].filter(Boolean).join(" ");
  return (
    <section className="resource-charts">
      <div className="resource-head">
        <h3 className="resource-title">{t("ui.health.limits")}</h3>
        <span className="muted">
          {t("ui.health.limits_about", { from: timeFmt().format(times[0]!), to: timeFmt().format(times[times.length - 1]!) })}
        </span>
        <InfoTip text={method} label={t("ui.common.how_measured")} />
      </div>
      <div className="resource-grid">
        {dimensions(samples).map((d) => (
          <ResourceChart key={d.key} label={d.label} qualification={d.qualification} signal={signals.find((s) => s.key === d.signalKey)} times={times} values={samples.map(d.pick)} />
        ))}
      </div>
    </section>
  );
}

function ResourceChart({ label, qualification, signal, times, values }: { label: string; qualification?: string; signal?: Signal; times: number[]; values: (number | null)[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const known = values.filter((v): v is number => v != null);
  if (known.length < 4) return null;
  const from = times[0]!;
  const to = times[times.length - 1]!;
  const x = (time: number) => ((time - from) / Math.max(1, to - from)) * VW;
  const y = (v: number) => VH - (Math.min(100, Math.max(0, v)) / 100) * VH;
  // A sample that wasn't read leaves a gap: nobody knows the load between its neighbours.
  const runs: (readonly [number, number])[][] = [[]];
  values.forEach((v, i) => {
    if (v != null) runs[runs.length - 1]!.push([x(times[i]!), y(v)]);
    else if (runs[runs.length - 1]!.length) runs.push([]);
  });
  const drawn = runs.filter((run) => run.length > 0);
  const path = (run: (readonly [number, number])[]) => run.map(([px, py], i) => `${i ? "L" : "M"}${svgPoint(px, py)}`).join("");
  const line = drawn.map((run) => (run.length > 1 ? path(run) : `${path(run)}h0`)).join("");
  const area = drawn.map((run) => `${path(run)}L${run[run.length - 1]![0]},${VH}L${run[0]![0]},${VH}Z`).join("");
  const limit = signal?.limit;
  const peakIndex = values.reduce<number>((best, v, i) => (v != null && v > (values[best] ?? -1) ? i : best), 0);
  const peak = values[peakIndex] ?? 0;
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => from + f * (to - from));
  const onMove = (e: MouseEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const at = from + ((e.clientX - box.left) / box.width) * (to - from);
    let best = 0;
    times.forEach((time, i) => {
      if (Math.abs(time - at) < Math.abs(times[best]! - at)) best = i;
    });
    setHover(best);
  };
  const hv = hover != null ? values[hover] : null;
  return (
    <div className="resource-chart">
      <div className="resource-chart-head">
        <div className="resource-label">
          <i className={`sig-dot ${signal?.status ?? "info"}`} /> {label}
          {qualification && <InfoTip text={qualification} label={t("ui.common.how_measured")} />}
        </div>
        <span className="resource-sentence">
          {limit && limit.share >= 0.01
            ? tx("ui.health.at_limit", { limit: percentValue(limit.from) }, { share: <b>{percent(limit.share)}</b> })
            : t("ui.health.recorded_peak", { peak: percentValue(peak) })}
        </span>
      </div>
      <div className="resource-plot" onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
        <div className="resource-yaxis" aria-hidden>
          <span style={{ top: "0%" }}>100%</span>
          <span style={{ top: "50%" }}>50%</span>
          <span style={{ top: "100%" }}>0</span>
        </div>
        <div className="resource-canvas">
          <svg viewBox={`0 0 ${VW} ${VH}`} preserveAspectRatio="none" role="img" aria-label={limit ? t("ui.health.chart_label", { dimension: label, limit: percentValue(limit.from), share: percent(limit.share), peak: percentValue(peak) }) : t("ui.health.chart_label_peak", { dimension: label, peak: percentValue(peak) })}>
            <line className="grid" x1="0" x2={VW} y1={y(50)} y2={y(50)} />
            <line className="grid" x1="0" x2={VW} y1={y(100)} y2={y(100)} />
            {limit && <line className="limit" x1="0" x2={VW} y1={y(limit.from)} y2={y(limit.from)} />}
            <path className="area" d={area} />
            <path className="line" d={line} vectorEffect="non-scaling-stroke" />
            {hover != null && <line className="cursor" x1={x(times[hover]!)} x2={x(times[hover]!)} y1="0" y2={VH} vectorEffect="non-scaling-stroke" />}
          </svg>
          <span className="peak" style={{ left: `${(x(times[peakIndex]!) / VW) * 100}%`, top: `${(y(peak) / VH) * 100}%` }} title={t("ui.health.peak", { peak: percentValue(peak), time: timeFmt().format(times[peakIndex]!) })} />
          {limit && <span className="limit-label">{percentValue(limit.from)}</span>}
          {hover != null && hv != null && (
            <span className="readout" style={{ left: `${(x(times[hover]!) / VW) * 100}%` }}>
              <b>{percentValue(hv)}</b> {timeFmt().format(times[hover]!)}
            </span>
          )}
        </div>
      </div>
      <div className="resource-xaxis" aria-hidden>
        {ticks.map((tick, i) => (
          <span key={i} style={{ left: `${i * 25}%` }}>
            {timeFmt().format(tick)}
          </span>
        ))}
      </div>
    </div>
  );
}
