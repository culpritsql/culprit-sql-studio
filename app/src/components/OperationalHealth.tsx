import type { Actionability } from "../gen/Actionability";
import type { OperationalCounterKind } from "../gen/OperationalCounterKind";
import type { Report } from "../gen/Report";
import { bytes, count } from "../lib/format";
import { worstFinding } from "../lib/health";
import { key, t } from "../lib/i18n";
import { slot, withElements } from "../lib/message-parts";
import { counters, sequences as sequencesOf, spaces as spacesOf } from "../lib/observations";
import type { ReactNode } from "react";
import { EvidencePanel } from "./EvidencePanel";
import "./operational-health.css";
import { AboutData } from "./AboutData";
import { TimedText } from "./ui/When";

export type OperationalHealthPanels = {
  hasEvidence: boolean;
  cards: ReactNode;
  details: ReactNode;
};

export function hasOperationalHealth(report: Report, panels?: OperationalHealthPanels): boolean {
  const s = report.snapshot;
  return spacesOf(s).length > 0
    || counters(s).length > 0
    || sequencesOf(s).length > 0
    || panels?.hasEvidence === true;
}

const COUNTERS: Record<OperationalCounterKind, () => string> = {
  "archive-failures": () => t("ui.operational_health.counter.archive_failures"),
  "subscription-apply-errors": () => t("ui.operational_health.counter.subscription_apply_errors"),
  "subscription-sync-errors": () => t("ui.operational_health.counter.subscription_sync_errors"),
  "standby-conflicts": () => t("ui.operational_health.counter.standby_conflicts"),
  "redo-log-waits": () => t("ui.operational_health.counter.redo_log_waits"),
  "checksum-failures": () => t("ui.operational_health.counter.checksum_failures"),
  "connection-failures": () => t("ui.operational_health.counter.connection_failures"),
};

const ACTIONABILITY: Record<Actionability, () => string> = {
  "needs-attention": () => t("ui.operational_health.actionability.needs_attention"),
  "optional-improvement": () => t("ui.operational_health.actionability.optional_improvement"),
  information: () => t("ui.operational_health.actionability.information"),
  history: () => t("ui.operational_health.actionability.history"),
};

const scopeLabel = (scope: string) => (scope === "server" ? t("ui.operational_health.scope.server") : t("ui.operational_health.scope.database"));

/**
 * Space, counters and bounds as one folded row: what was allocated, which error counters moved, how close identities
 * are to their bounds. Findings decide whether they need attention; what these numbers can't say is under About.
 */
export function OperationalHealth({ report, panels }: { report: Report; panels?: OperationalHealthPanels }) {
  if (!hasOperationalHealth(report, panels)) return null;
  const s = report.snapshot;
  const spaces = spacesOf(s);
  const counterRows = counters(s);
  const allSequences = sequencesOf(s);
  const issues = (report.findings ?? []).filter((f) => f.facts?.signal_slot === "operational-health");
  const worst = worstFinding(report, (f) => f.facts?.signal_slot === "operational-health");
  const flagged = new Set(issues.map((f) => f.subject.name));
  const sequences = [...allSequences].sort((a, b) => Number(flagged.has(b.name)) - Number(flagged.has(a.name))).slice(0, 100);
  return <EvidencePanel layout="folded" title={t("ui.operational_health.title")} lede={issues[0]?.title}
    tag={issues.length > 0 ? <span className={worst && worst.severity !== "low" ? `tag ${worst.severity}` : "tag"}>{t("ui.operational_health.related_findings", { count: String(issues.length) })}</span> : undefined}>
    {spaces.length > 0 && <div className="operational-grid">{spaces.map((sp) => {
      const growth = sp.growth_enabled === null ? "unmeasured" : sp.growth_enabled ? "configured" : "unavailable";
      return <div className="operational-card" key={`${sp.scope}:${sp.name}`}>
        <h4>{sp.name}</h4>
        <p>{withElements(t("ui.operational_health.space_used", { used: slot(0), total: bytes(sp.total_bytes) }), [<b key="used">{bytes(sp.used_bytes)}</b>])}</p>
        <p className="muted">{scopeLabel(sp.scope)} · {sp.limit_bytes !== null ? t("ui.operational_health.growth_limit", { growth, limit: bytes(sp.limit_bytes) }) : t("ui.operational_health.growth", { growth })}</p>
        {sp.parts.length > 0 && <dl>{sp.parts.map((p) => <div key={p.name}><dt>{p.name}</dt><dd>{bytes(p.bytes)}</dd></div>)}</dl>}
        {sp.reuse_wait && <p>{withElements(t("ui.operational_health.log_reuse", { reason: slot(0) }), [<code key="reason">{sp.reuse_wait}</code>])}</p>}
      </div>;
    })}</div>}
    {panels?.cards}
    {counterRows.length > 0 && <details className="operational-health-more"><summary>{t("ui.operational_health.counters", { count: String(counterRows.length) })}</summary><div className="operational-grid">{counterRows.map((c) => <div className="operational-card" key={`${c.kind}:${c.subject}`}>
      <h4>{COUNTERS[c.kind]()}</h4><p>{withElements(t("ui.operational_health.counter_recorded", { subject: c.subject, count: slot(0) }), [<b key="count">{count(c.count)}</b>])}</p>
      <p className="muted">{c.since ? <TimedText message={key("ui.operational_health.counter_since")} times={{ since: c.since }} args={{ scope: scopeLabel(c.scope) }} /> : t("ui.operational_health.counter_reset_unknown", { scope: scopeLabel(c.scope) })}</p>
      {c.before && <p><TimedText message={key("ui.operational_health.counter_between")} times={{ from: c.before.at, to: s.taken_at }} args={{ count: count(c.count - c.before.count) }} /></p>}
      {c.last_event_at && <p className="muted"><TimedText message={key("ui.operational_health.counter_last_event")} times={{ at: c.last_event_at }} /></p>}
    </div>)}</div></details>}
    {allSequences.length > 0 && <details className="operational-health-more"><summary>{t("ui.operational_health.sequences", { count: String(allSequences.length) })}</summary>{allSequences.length > 100 && <p className="muted">{t("ui.operational_health.sequences_first_100")}</p>}<div className="operational-grid">{sequences.map((seq) => <div className="operational-card" key={seq.name}>
      <h4>{seq.name}</h4><dl><div><dt>{t("ui.operational_health.sequence_allocation")}</dt><dd>{seq.current}</dd></div><div><dt>{t("ui.operational_health.sequence_increment")}</dt><dd>{seq.increment}</dd></div><div><dt>{t("ui.operational_health.sequence_bounds")}</dt><dd>{t("ui.operational_health.sequence_range", { minimum: seq.minimum, maximum: seq.maximum })}</dd></div></dl>
      <p className="muted">{t("ui.operational_health.sequence_cycling", { cycling: seq.cycles ? "enabled" : "disabled" })}</p>
    </div>)}</div></details>}
    {panels?.details}
    {issues.length > 0 && <details className="operational-health-more"><summary>{t("ui.operational_health.related_findings", { count: String(issues.length) })}</summary><ul>{issues.map((f) => <li key={f.id}>{f.title} <span className="muted">· {ACTIONABILITY[f.actionability]()}</span></li>)}</ul></details>}
    <AboutData limitations={[
      t("ui.operational_health.intro"),
      ...(spaces.length > 0 ? [t("ui.operational_health.free_space_unmeasured")] : []),
      ...(counterRows.length > 0 ? [t("ui.operational_health.counter_note")] : []),
    ]} />
  </EvidencePanel>;
}
