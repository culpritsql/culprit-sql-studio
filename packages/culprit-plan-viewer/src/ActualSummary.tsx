import { Clock, Cpu, Database, Gauge, HardDrive, Scale, TriangleAlert, Users } from "lucide-react";
import type { ReactNode } from "react";
import { useViewer } from "./host.js";
import type { Translate } from "./messages.js";
import { actualFacts, estRowsForRuns, measuredRunWords, planEngineName } from "./plan.js";
import type { ViewerPlan } from "./viewer-plan.js";

function where(t: Translate, node: { op: string; object: string | null }): string {
  const table = node.object?.split(".").pop();
  return table ? t("ui.actual_summary.op_on", { op: node.op, table }) : node.op;
}

function Stat({ icon, value, label, title }: { icon: ReactNode; value: string; label: string; title?: string }) {
  return (
    <span className="as-stat" title={title}>
      {icon}
      <b>{value}</b>
      <span>{label}</span>
    </span>
  );
}

/**
 * What a measured run cost, in words: how long it took, what it read, how much memory it was given and used, and the
 * operators that explain the time (slowest step, worst estimate, a worker doing most of the work, a spill).
 * Each callout selects its operator in the diagram.
 */
export function ActualSummary({ plan, onPick }: { plan: ViewerPlan; onPick?: (id: number) => void }) {
  const { count, dataSize, duration, percent, rowCount, t, tx, when } = useViewer();
  const f = actualFacts(plan);
  if (!f) return null;
  const words = measuredRunWords(plan.engine);
  const memory = f.grantedKb != null && f.grantedKb > 0 && f.usedKb != null ? { granted: f.grantedKb, used: f.usedKb } : null;
  const callouts: { key: string; tone: "hot" | "warn" | "info"; icon: ReactNode; text: ReactNode; node?: number; title?: string }[] = [];
  if (f.slowest && f.slowest.share >= 0.2) {
    callouts.push({
      key: "slowest",
      tone: "hot",
      icon: <Gauge size={13} />,
      text: <>{tx("ui.actual_summary.slowest", { time: duration(f.slowest.ms), share: percent(f.slowest.share) }, { operator: <b>{where(t, f.slowest.node)}</b> })}</>,
      node: f.slowest.node.id,
      title: t("ui.actual_summary.slowest_hint"),
    });
  }
  if (f.worstEstimate) {
    const n = f.worstEstimate.node;
    const expected = estRowsForRuns(plan, n);
    callouts.push({
      key: "estimate",
      tone: "warn",
      icon: <Scale size={13} />,
      text: (
        <>
          {tx(
            "ui.actual_summary.estimate",
            { expected: rowCount(expected), factor: count(Math.abs(f.worstEstimate.factor)) },
            { actual: <b>{count(n.act_rows ?? 0)}</b>, operator: <b>{where(t, n)}</b> },
          )}
        </>
      ),
      node: f.worstEstimate.node.id,
      title: t("ui.actual_summary.estimate_hint"),
    });
  }
  if (f.skew) {
    callouts.push({
      key: "skew",
      tone: "warn",
      icon: <Users size={13} />,
      text: <>{tx("ui.actual_summary.skew", { threads: String(f.skew.threads), share: percent(f.skew.busiest) }, { operator: <b>{where(t, f.skew.node)}</b> })}</>,
      node: f.skew.node.id,
      title: t("ui.actual_summary.skew_hint"),
    });
  }
  if (f.spilled) {
    callouts.push({
      key: "spill",
      tone: "warn",
      icon: <HardDrive size={13} />,
      text: f.spillPages > 0 ? t("ui.actual_summary.spill_pages", { n: f.spillPages, pages: count(f.spillPages) }) : t("ui.actual_summary.spill"),
      title: words.spill ? t(words.spill) : undefined,
    });
  }
  return (
    <div className="actual-summary">
      <div className="as-head">
        <span className="as-kicker">{f.lastRunAt ? t("ui.common.last_run") : t("ui.actual_summary.measured_run")}</span>
        {f.elapsedMs != null && (
          <span className="as-elapsed" title={t("ui.actual_summary.elapsed")}>
            <Clock size={14} />
            {duration(f.elapsedMs)}
          </span>
        )}
        <span className="as-stats">
          {f.cpuMs != null && (
            <Stat
              icon={<Cpu size={12} />}
              value={duration(f.cpuMs)}
              label={t("ui.actual_summary.cpu")}
              title={f.workers ? t("ui.actual_summary.across_workers", { workers: String(f.workers) }) : undefined}
            />
          )}
          {f.udfCpuMs != null && f.udfCpuMs > 0 && (
            <Stat icon={null} value={duration(f.udfCpuMs)} label={t("ui.actual_summary.udf_cpu")} title={t("ui.actual_summary.udf_cpu_hint")} />
          )}
          {f.logicalReads != null && (
            <Stat
              icon={<Database size={12} />}
              value={count(f.logicalReads)}
              label={f.physicalReads ? t("ui.actual_summary.reads_from_disk", { disk: count(f.physicalReads) }) : t("ui.actual_summary.reads")}
              title={words.reads ? t(words.reads) : undefined}
            />
          )}
          {f.rows != null && <Stat icon={null} value={count(f.rows)} label={t("ui.actual_summary.rows", { n: f.rows })} />}
          {f.workers != null && f.workers > 1 && <Stat icon={<Users size={12} />} value={String(f.workers)} label={t("ui.actual_summary.workers", { n: f.workers })} />}
        </span>
      </div>
      {f.lastRunAt && (
        <p className="as-note" title={when(f.lastRunAt).full}>
          {t("ui.actual_summary.last_run_at", { at: when(f.lastRunAt).short })}
        </p>
      )}
      {memory && (
        <div className="as-memory" title={t("ui.actual_summary.memory_hint", { engine: planEngineName(plan) })}>
          <span className="as-label">{t("ui.actual_summary.memory")}</span>
          <span className="as-bar" aria-hidden>
            <span style={{ width: `${Math.min(100, (memory.used / memory.granted) * 100)}%` }} />
          </span>
          <span>
            {tx("ui.actual_summary.memory_used", { granted: dataSize(memory.granted, "kb") }, { used: <b>{dataSize(memory.used, "kb")}</b> })}
          </span>
        </div>
      )}
      {f.grantedKb != null && f.grantedKb > 0 && f.usedKb == null && <p className="as-note">{t("ui.actual_summary.memory_unrecorded", { granted: dataSize(f.grantedKb, "kb") })}</p>}
      {f.triggers.length > 0 && (
        <section className="actual-triggers" aria-label={t("ui.actual_summary.triggers_label")}>
          <h4>{t("ui.actual_summary.triggers")}</h4>
          <p className="muted">{t("ui.actual_summary.triggers_note")}</p>
          <ul>
            {f.triggers.map((trigger, i) => (
              <li key={`${trigger.name}-${i}`}>
                <span>
                  {trigger.relation ? tx("ui.actual_summary.trigger_on", { relation: trigger.relation }, { trigger: <b>{trigger.name}</b> }) : <b>{trigger.name}</b>}
                </span>
                <span>
                  {duration(trigger.ms)} ·{" "}
                  {trigger.calls == null ? t("ui.actual_summary.calls_unrecorded") : t("ui.actual_summary.calls", { n: trigger.calls, calls: count(trigger.calls) })}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {!f.timed && (
        <div className="as-note">
          <TriangleAlert size={12} /> {f.lastRunAt ? t("ui.actual_summary.untimed_past", { engine: planEngineName(plan) }) : t("ui.actual_summary.untimed_run")}
        </div>
      )}
      {callouts.length > 0 && (
        <div className="as-callouts">
          {callouts.map((c) =>
            c.node != null && onPick ? (
              <button type="button" key={c.key} className={`as-callout ${c.tone}`} title={c.title} onClick={() => onPick(c.node!)}>
                {c.icon}
                <span>{c.text}</span>
              </button>
            ) : (
              <span key={c.key} className={`as-callout ${c.tone}`} title={c.title}>
                {c.icon}
                <span>{c.text}</span>
              </span>
            ),
          )}
        </div>
      )}
    </div>
  );
}
