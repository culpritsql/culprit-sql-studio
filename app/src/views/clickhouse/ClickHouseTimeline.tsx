import { Activity, Cpu, HardDrive, Layers, MemoryStick, Server } from "lucide-react";
import { ClickHouseSections, type ClickHouseSection, remainingObservations } from "./ClickHouseSections";
import { useMemo, useState } from "react";
import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import type { ClickHouseNodeMinute } from "../../gen/ClickHouseNodeMinute";
import type { ClickHouseActivityMinute } from "../../gen/ClickHouseActivityMinute";
import type { ClickHouseDiskSpace } from "../../gen/ClickHouseDiskSpace";
import { bytes, count, duration, percent, when } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import { type Bucket, TimeChart, VH, rangeLabel } from "../../components/TimeChart";

function pressureSummary(point: Extract<ClickHouseObservation, { kind: "node-pressure" }>["observation"]) {
  const { node, metric, values } = point;
  switch (metric) {
    case "quota-cpu":
      return t("provider.clickhouse.pressure.cpu.summary", { node, value: percent(Math.min(...values)) });
    case "memory-headroom":
      return t("provider.clickhouse.pressure.memory.summary", { node, value: percent(Math.max(...values)) });
    case "replicated-merge-queue":
      return t("provider.clickhouse.pressure.merges.summary", { node, earlier: count(values[0]), recent: count(values.at(-1)) });
  }
}

type Minute = { node?: ClickHouseNodeMinute; activity?: ClickHouseActivityMinute; globalQueueMs?: number };
const measures = {
  quota_cpu_fraction: { label: key("ui.clickhouse.quota_cpu"), format: percent, icon: Cpu },
  host_cpu_fraction: { label: key("ui.clickhouse.host_cpu"), format: percent, icon: Cpu },
  resident_bytes: { label: key("ui.clickhouse.rss"), format: bytes, icon: MemoryStick },
  cgroup_headroom_bytes: { label: key("ui.clickhouse.headroom"), format: bytes, icon: MemoryStick },
  host_available_bytes: { label: key("ui.clickhouse.available"), format: bytes, icon: MemoryStick },
  queued_merges: { label: key("ui.clickhouse.queued_merges"), format: count, icon: Layers },
  replica_queue: { label: key("ui.clickhouse.backlog"), format: count, icon: Layers },
  globalQueueMs: { label: key("ui.clickhouse.worker_queue_time"), format: duration, icon: Activity },
  running_queries: { label: key("ui.clickhouse.running"), format: count, icon: Activity },
} as const;
type Measure = keyof typeof measures;
const keys = Object.keys(measures) as Measure[];
const minuteMs = 60_000;

function measured(row: Minute | undefined, metric: Measure): number | null {
  if (metric === "globalQueueMs") return row?.globalQueueMs ?? null;
  if (metric === "running_queries") return row?.activity ? Number(row.activity.running_queries) : null;
  return row?.node?.[metric] ?? null;
}

function nodeHistory(rows: ClickHouseObservation[]) {
  const minutes = new Map<number, Minute>();
  const disks: ClickHouseDiskSpace[] = [];
  let node: string | undefined;
  for (const row of rows) {
    if (row.kind === "worker-pool-window") {
      node = row.observation.node;
      for (const sample of row.observation.minutes) {
        const time = Number(sample.minute) * 1000;
        minutes.set(time, { ...minutes.get(time), globalQueueMs: Number(sample.wait_us) / 1000 });
      }
      continue;
    }
    if (row.kind === "node-pressure") node = row.observation.node;
    if (row.kind === "disk-space") {
      disks.push(row.observation);
      node = row.observation.node;
    }
    if (row.kind !== "node-minute" && row.kind !== "activity-minute") continue;
    node = row.observation.node;
    const time = Number(row.observation.minute) * 1000;
    const minute = minutes.get(time) ?? {};
    if (row.kind === "node-minute") minute.node = row.observation;
    else minute.activity = row.observation;
    minutes.set(time, minute);
  }
  const times = Array.from(minutes.keys()).sort((a, b) => a - b);
  const available = keys.filter(metric => times.some(time => measured(minutes.get(time), metric) !== null));
  return { node, minutes, times, disks, available };
}

type History = ReturnType<typeof nodeHistory>;

function MetricTrend({ history, metric }: { history: History; metric: Measure }) {
  const { minutes, times } = history;
  const { format, label } = measures[metric];
  const buckets: Bucket[] = [];
  for (const start of times) {
    const previous = buckets.at(-1);
    if (previous && previous.end < start) buckets.push({ start: previous.end, end: start, unknown: true });
    buckets.push({ start, end: start + minuteMs, unknown: measured(minutes.get(start), metric) === null });
  }
  const values = buckets.map(bucket => measured(minutes.get(bucket.start), metric));
  const peak = Math.max(...values.map(v => v ?? 0));
  // Count axes have whole units. Fractional CPU readings keep their measured range.
  const scale = Math.max(peak, format === percent ? 0.01 : 1);
  return <>
    <div className="ch-trend-caption"><span>{rangeLabel(times[0]!, times[times.length - 1]! + minuteMs)}</span>
      <span>{t("ui.clickhouse.peak_value", { value: format(peak) })}</span></div>
    <TimeChart buckets={buckets} max={scale} format={format} height={112} ariaLabel={t(label)} lane={false}
      readout={index => {
        const activity = minutes.get(buckets[index]!.start)?.activity;
        return <>{format(values[index])}{activity && <small> · {t("ui.clickhouse.background", {
          queries: count(Number(activity.running_queries)), merges: count(Number(activity.merges)),
          mutations: count(Number(activity.mutations)), fetches: count(Number(activity.replica_fetches)),
        })}</small>}</>;
      }}>
      {({ x, y }) => buckets.map((bucket, index) => {
        const value = values[index];
        if (value == null) return null;
        const left = x(bucket.start), right = x(bucket.end);
        return <g key={bucket.start}>
          <rect x={left} y={y(value)} width={right-left} height={VH-y(value)} className="ch-minute-fill" />
          <line x1={left} x2={right} y1={y(value)} y2={y(value)} className="ch-minute-line" />
        </g>;
      })}
    </TimeChart>
  </>;
}

function DiskCapacity({ disks }: { disks: ClickHouseDiskSpace[] }) {
  if (!disks.length) return null;
  return <section className="ch-storage">
    <h4><HardDrive size={15} aria-hidden />{t("ui.clickhouse.storage")}</h4>
    {disks.map(disk => {
      const free = Number(disk.available_bytes), total = Number(disk.total_bytes);
      const used = total > 0 ? Math.min(1, Math.max(0, 1 - free / total)) : null;
      const at = when(new Date(Number(disk.observed_us) / 1000).toISOString());
      return <div className="ch-disk" key={disk.disk}>
        <span className="ch-disk-name">{disk.disk}</span>
        {used !== null && <span className="ch-capacity-bar" aria-hidden><i style={{ width: `${used * 100}%` }} /></span>}
        <span>{t("ui.clickhouse.capacity_free", { free: bytes(free), total: bytes(total) })}</span>
        <time title={at.full}>{at.short}</time>
      </div>;
    })}
  </section>;
}

export function ClickHouseTimeline({ rows, sections = [] }: {
  rows: ClickHouseObservation[]; sections?: ClickHouseSection[];
}) {
  const legacyRows = useMemo(() => remainingObservations(rows, sections), [rows, sections]);
  return <><ClickHouseSections sections={sections} /><LegacyTimeline rows={legacyRows} /></>;
}

function LegacyTimeline({ rows }: { rows: ClickHouseObservation[] }) {
  const [selected, select] = useState<Measure>("quota_cpu_fraction");
  const history = useMemo(() => nodeHistory(rows), [rows]);
  const { node, times, minutes, disks, available } = history;
  if (!node) return null;
  const metric = available.includes(selected) ? selected : available[0];
  const latest = times.at(-1);
  const latestMinute = latest === undefined ? undefined : minutes.get(latest);
  const principal = [
    available.includes("quota_cpu_fraction") ? "quota_cpu_fraction" : "host_cpu_fraction",
    "resident_bytes", "running_queries", "replica_queue",
  ] as const;
  return <div className="ch-timeline">
    <header className="ch-node"><Server size={16} aria-hidden /><h4>{t("ui.clickhouse.node_history", { node })}</h4>
      {latest !== undefined && <span>{t("ui.clickhouse.last_minute", { time: when(new Date(latest).toISOString()).short })}</span>}</header>
    {rows.filter(row => row.kind === "node-pressure").map(({ observation }) =>
      <p key={observation.metric}>{pressureSummary(observation)}</p>)}
    {metric && <>
      <div className="ch-metrics">{principal.filter(k => available.includes(k)).map(k => {
        const { icon: Icon, label, format } = measures[k];
        return <button type="button" key={k} className="ch-metric" aria-pressed={k === metric} onClick={() => select(k)}>
          <span><Icon size={14} aria-hidden />{t(label)}</span><strong>{format(measured(latestMinute, k))}</strong>
        </button>;
      })}</div>
      <section className="ch-trend">
        <div className="ch-trend-head"><h4>{t("ui.clickhouse.trend")}</h4>
          <select aria-label={t("ui.clickhouse.measure")} value={metric} onChange={e => select(e.target.value as Measure)}>
            {available.map(k => <option key={k} value={k}>{t(measures[k].label)}</option>)}
          </select></div>
        <MetricTrend history={history} metric={metric} />
      </section>
    </>}
    <DiskCapacity disks={disks} />
  </div>;
}
