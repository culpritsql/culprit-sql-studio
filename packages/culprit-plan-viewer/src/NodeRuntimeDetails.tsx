import type { ReactNode } from "react";
import { DEFAULT_ENGINES } from "./defaults.js";
import { useViewer, type Viewer } from "./host.js";
import type { Engine } from "./types.js";
import type { ViewerNode } from "./viewer-plan.js";

type MeasuredNode = Pick<ViewerNode, "facts" | "runtime">;
const MAX_VISIBLE_WORKERS = 8;
const MIN_WORKER_BAR_PERCENT = 3;

function positive(value: number | null | undefined): number | null {
  return value != null && value > 0 ? value : null;
}

/** Zero is an observation for reads, times and WAL. Space and spill rows describe positive usage. */
function ioMeasurements({ facts, runtime }: MeasuredNode) {
  return {
    logicalReads: runtime?.logical_reads,
    physicalReads: runtime?.physical_reads,
    spillPages: positive(runtime?.spill_pages),
    cpuMs: runtime?.cpu_ms,
    heapFetches: positive(facts.heap_fetches),
    sortSpaceKb: positive(facts.sort_space_kb),
    diskUsageKb: positive(facts.disk_usage_kb),
    readMs: facts.io_read_ms,
    writeMs: facts.io_write_ms,
    walBytes: facts.wal_bytes,
    executionMode: facts.actual_execution_mode,
  };
}

function formatPages({ dataSize, exact }: Pick<Viewer, "dataSize" | "exact">, pages: number, engine?: Engine): string {
  const base = exact(pages);
  const sizeKb = engine ? DEFAULT_ENGINES[engine]?.page_size_kb : null;
  if (sizeKb == null || pages <= 0) return base;
  return `${base} (${dataSize(pages * sizeKb, "kb")})`;
}

function cacheSplit({ percent, t }: Pick<Viewer, "percent" | "t">, hitShare: number) {
  return (
    <div className="nd-split">
      <div className="nd-split-bar">
        <span className="hit" style={{ width: `${hitShare * 100}%` }} />
        <span className="disk" style={{ width: `${(1 - hitShare) * 100}%` }} />
      </div>
      <div className="nd-split-legend">
        <span>
          <i className="hit" />
          {t("ui.node_details.cache_hit_share", { share: percent(hitShare) })}
        </span>
        <span>
          <i className="disk" />
          {t("ui.node_details.disk_read_share", { share: percent(1 - hitShare) })}
        </span>
      </div>
    </div>
  );
}

function Measurement({ label, children }: { label: string; children: ReactNode }) {
  return <><dt>{label}</dt><dd>{children}</dd></>;
}

export function NodeIoDetails({ node, engine }: { node: MeasuredNode; engine?: Engine }) {
  const viewer = useViewer();
  const { dataSize, duration, exact, t } = viewer;
  const io = ioMeasurements(node);
  if (Object.values(io).every((value) => value == null)) return null;

  const { logicalReads, physicalReads, executionMode } = io;
  const cachedReads = logicalReads != null && physicalReads != null ? Math.max(0, logicalReads - physicalReads) : null;
  return (
    <section className="nd-card">
      <h4>{t("ui.node_details.io_buffers")}</h4>
      <dl>
        {logicalReads != null && <Measurement label={t("ui.node_details.logical_reads")}>{formatPages(viewer, logicalReads, engine)}</Measurement>}
        {cachedReads != null && cachedReads > 0 && (
          <Measurement label={t("ui.node_details.from_cache")}>{formatPages(viewer, cachedReads, engine)}</Measurement>
        )}
        {physicalReads != null && physicalReads > 0 && (
          <Measurement label={t("ui.node_details.from_disk")}>{formatPages(viewer, physicalReads, engine)}</Measurement>
        )}
        {io.spillPages != null && (
          <Measurement label={t("ui.node_details.spill_pages")}>
            <span className="nd-ratio bad">{formatPages(viewer, io.spillPages, engine)}</span>
          </Measurement>
        )}
        {io.sortSpaceKb != null && <Measurement label={t("ui.node_details.sort_memory")}>{dataSize(io.sortSpaceKb, "kb")}</Measurement>}
        {io.diskUsageKb != null && io.sortSpaceKb == null && (
          <Measurement label={t("ui.node_details.work_memory")}>{dataSize(io.diskUsageKb, "kb")}</Measurement>
        )}
        {io.heapFetches != null && <Measurement label={t("ui.node_details.heap_fetches")}>{exact(io.heapFetches)}</Measurement>}
        {io.cpuMs != null && <Measurement label={t("ui.node_details.cpu_time")}>{duration(io.cpuMs)}</Measurement>}
        {io.readMs != null && <Measurement label={t("ui.node_details.io_read_time")}>{duration(io.readMs)}</Measurement>}
        {io.writeMs != null && <Measurement label={t("ui.node_details.io_write_time")}>{duration(io.writeMs)}</Measurement>}
        {io.walBytes != null && <Measurement label={t("ui.node_details.wal_bytes")}>{dataSize(io.walBytes, "bytes")}</Measurement>}
        {executionMode != null && (
          <Measurement label={t("ui.node_details.execution_mode")}>
            {executionMode.kind === "batch"
              ? t("ui.node_details.mode_batch")
              : executionMode.kind === "row"
                ? t("ui.node_details.mode_row")
                : executionMode.value}
          </Measurement>
        )}
      </dl>
      {logicalReads != null && logicalReads > 0 && cachedReads != null && cacheSplit(viewer, cachedReads / logicalReads)}
    </section>
  );
}

export function NodeParallelism({ node }: { node: MeasuredNode }) {
  const { t, count } = useViewer();
  const planned = node.facts.workers_planned;
  const launched = node.facts.workers_launched;
  const rows = node.runtime?.thread_rows ?? [];
  if (planned == null && launched == null && rows.length <= 1) return null;

  // Keep the scale relative to all workers, including the ones beyond the display limit.
  const maximum = rows.reduce((largest, value) => Math.max(largest, value), 1);
  return (
    <section className="nd-card">
      <h4>{t("ui.node_details.parallelism")}</h4>
      <dl>
        {(launched != null || planned != null) && (
          <Measurement label={t("ui.node_details.workers_launched")}>
            {launched != null && planned != null
              ? t("ui.node_details.workers_of_planned", { launched: String(launched), planned: String(planned) })
              : String(launched ?? planned)}
          </Measurement>
        )}
      </dl>
      {rows.length > 1 && (
        <div className="nd-workers">
          {rows.slice(0, MAX_VISIBLE_WORKERS).map((value, index) => (
            <div key={index} className="nd-worker-row">
              <span className="muted">{t("ui.node_details.worker_rows", { worker: String(index + 1) })}</span>
              <span className="nd-worker-bar">
                <span style={{ width: `${Math.max(MIN_WORKER_BAR_PERCENT, (value / maximum) * 100)}%` }} />
              </span>
              <span className="num">{count(value)}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
