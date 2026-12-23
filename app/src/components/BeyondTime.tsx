import { sectionBody } from "../lib/report-sections";
import type { Engine } from "../gen/Engine";
import type { FileIo } from "../gen/FileIo";
import type { Replica } from "../gen/Replica";
import type { Report } from "../gen/Report";
import { evidencePresentation, constraintLabel } from "../lib/engines";
import { bytes, count, duration, storageLatency } from "../lib/format";
import { t } from "../lib/i18n";
import { commonIoContext, fileIoKey, ioContext, recordedIoDetails, sameIoContext, storageAverage } from "../lib/file-io";
import { replicaState, replicaStatus, storageStatus, tableSignalWarning, worstFinding } from "../lib/health";
import type { ReactNode } from "react";
import type { Finding } from "../gen/Finding";
import type { TableStat } from "../gen/TableStat";

export type TableSignalProps = { report: Report; table: TableStat };
export type FindingEvidenceProps = { report: Report; finding: Finding };
import { IoHeader, IoRow, TableFact } from "./EvidenceLayout";
import { SignalTile } from "./SignalTile";
import { InfoTip } from "./ui/InfoTip";
import { ReplicationEvidence } from "./ReplicationEvidence";

/** Storage, replication and table signals draw on their matching findings. */
type Status = "good" | "watch" | "bad" | "info";
const RANK: Record<Status, number> = { bad: 0, watch: 1, good: 2, info: 3 };

// ── storage and replication ─────────────────────────────────────────────────────────────────────

function kindLabel(kind: FileIo["kind"]): string {
  switch (kind) {
    case "data":
      return t("ui.beyond_time.file_kind.data");
    case "log":
      return t("ui.beyond_time.file_kind.log");
    case "temp":
      return t("ui.beyond_time.file_kind.temp");
    case "other":
      return t("ui.beyond_time.file_kind.other");
  }
}

function avg(ms: number | null, n: number): number | null {
  const average = ms != null && Number.isFinite(ms) && ms >= 0 && Number.isFinite(n) && n > 0 ? ms / n : null;
  return average != null && Number.isFinite(average) ? average : null;
}

/** Where a file's numbers come from, said once under its name: its database, or the whole server. */
function fileWhere(f: FileIo): string | null {
  if (f.scope === "server") return t("ui.beyond_time.scope.server");
  if (f.scope === "database") return f.database ?? t("ui.beyond_time.scope.this_database");
  return f.database ?? null;
}

function fileName(f: FileIo): string {
  const name = f.database && !f.name.startsWith(f.database) ? `${f.database} · ${f.name}` : f.name;
  const scope = f.scope === "server" ? t("ui.beyond_time.scope.server") : f.scope === "database" ? (f.database ?? t("ui.beyond_time.scope.this_database")) : t("ui.beyond_time.scope.unrecorded");
  return scope ? t("ui.beyond_time.file_scope", { file: name, scope }) : name;
}

function storageLead(files: FileIo[], engine: Engine, report: Report): { text: string; status: Status } {
  const timed = files.filter((f) => f.read_ms != null || f.write_ms != null);
  if (timed.length === 0) {
    return { text: t(evidencePresentation(engine).storage_untimed), status: "info" };
  }
  const slow = [...files].map((f) => ({ f, s: storageStatus(report, f) })).sort((a, b) => RANK[a.s] - RANK[b.s])[0];
  if (slow && (slow.s === "bad" || slow.s === "watch")) {
    const f = slow.f;
    const finding = worstFinding(report, (f) => f.facts?.signal_slot === "slow-storage");
    return { text: finding ? t("ui.beyond_time.finding_lead", { title: finding.title }) : t("ui.beyond_time.storage.recorded", { file: fileName(f) }), status: slow.s };
  }
  const reads = storageAverage(files.filter((file) => file.kind === "data" || file.kind === "temp"), false);
  const logs = storageAverage(files.filter((file) => file.kind === "log"), true);
  const kind = logs?.kind ?? "writes";
  const read = reads == null ? null : storageLatency(reads.ms);
  const log = logs == null ? null : storageLatency(logs.ms);
  const text =
    read != null && log != null
      ? t("ui.beyond_time.storage.reads_and_log", { reads: read, kind, log })
      : read != null
        ? t("ui.beyond_time.storage.reads", { reads: read })
        : log != null
          ? t("ui.beyond_time.storage.log", { kind, log })
          : t(files.some((file) => file.context.read !== "storage-operation" || file.context.write !== "storage-operation")
            ? "view.dashboard.storage.native" : "view.dashboard.storage.mixed");
  return { text, status: "info" };
}

/** One file's average time for one kind of operation (`reads`, `writes` or `flushes`), with how many it averages. */
function Latency({ ms, n, kind }: { ms: number | null; n: number; kind: "reads" | "writes" | "flushes" }) {
  if (!Number.isFinite(n) || n <= 0) return <span className="io-cell muted">—</span>;
  const a = avg(ms, n);
  return (
    <span className="io-cell" title={a != null && ms != null ? t("ui.beyond_time.latency_total", { n, count: count(n), kind, total: duration(ms) }) : t("ui.beyond_time.latency_untimed", { n, count: count(n), kind })}>
      <b>{a == null ? t("ui.beyond_time.untimed") : storageLatency(a)}</b>
      <span className="muted"> × {count(n)}</span>
    </span>
  );
}

function NativeFileFacts({ file }: { file: FileIo }) {
  const details = recordedIoDetails(file);
  if (details.length === 0) return null;
  return (
    <details className="io-facts" data-own-click>
      <summary>{t("ui.beyond_time.storage.native_facts")}</summary>
      <ul>{details.map((detail) => <li key={detail}>{detail}</li>)}</ul>
    </details>
  );
}

/**
 * Average read and write time per file since startup, slowest first, under one sentence. What the counts mean is said
 * once under the table for the accounting most files share, and on a row only when that file counts differently.
 */
export function StorageLatency({ files, engine, report, compact }: { files: FileIo[]; engine: Engine; report: Report; compact?: boolean }) {
  if (files.length === 0) return null;
  const lead = storageLead(files, engine, report);
  const written = files.filter((f) => f.writes > 0);
  const hasFlushes = written.some((f) => f.write_operation === "flush");
  const writeHeading = hasFlushes ? (written.every((f) => f.write_operation === "flush") ? t("ui.beyond_time.flushes") : t("ui.beyond_time.writes_flushes")) : t("ui.beyond_time.writes");
  const shown = files.slice(0, compact ? 8 : 12);
  const common = commonIoContext(shown);
  return (
    <section className="io-panel">
      {!compact && (
        <div className="io-head">
          <h4>{t("ui.beyond_time.storage.title")}</h4>
          <InfoTip text={t(evidencePresentation(engine).storage_about)} label={t("ui.common.how_measured")} />
        </div>
      )}
      <p className={`beyond-lead ${lead.status}`}>{lead.text}</p>
      <div className="io-table" role="table" aria-label={t("ui.beyond_time.storage.label")}>
        <IoRow className="io-th">
          <IoHeader>{t("ui.beyond_time.file")}</IoHeader>
          <IoHeader>{t("ui.beyond_time.reads")}</IoHeader>
          <IoHeader>{writeHeading}</IoHeader>
        </IoRow>
        {shown.map((f) => {
          const where = fileWhere(f);
          return (
            <IoRow key={fileIoKey(f)}>
              <div className="io-source" role="cell">
                <span className="io-name">
                  <i className={`sig-dot ${storageStatus(report, f)}`} aria-hidden />
                  <span className="io-file" title={f.stats_reset ? t("ui.beyond_time.stats_since", { file: fileName(f), reset: f.stats_reset }) : t("ui.beyond_time.stats_unrecorded", { file: fileName(f) })}>
                    {f.name}
                  </span>
                  {where && <span className="io-where">{where}</span>}
                  <span className={`io-kind ${f.kind}`}>{kindLabel(f.kind)}</span>
                </span>
                {common && !sameIoContext(f.context, common) && <span className="io-context muted">{ioContext(f.context)}</span>}
                <NativeFileFacts file={f} />
              </div>
              <Latency ms={f.read_ms} n={f.reads} kind="reads" />
              <Latency ms={f.write_ms} n={f.writes} kind={f.write_operation === "flush" ? "flushes" : "writes"} />
            </IoRow>
          );
        })}
      </div>
      {common && <p className="io-foot">{ioContext(common)}</p>}
    </section>
  );
}

function roleLabel(role: Replica["role"]): string {
  switch (role) {
    case "replica":
      return t("ui.beyond_time.role.replica");
    case "this-server":
      return t("ui.beyond_time.role.this_server");
    case "slot":
      return t("ui.beyond_time.role.slot");
  }
}

/** Replicas, this server's own lag when it is one, and replication slots. */
export function Replication({ replicas, report }: { replicas: Replica[]; report: Report }) {
  const evidence = sectionBody(report, "shared", "replication");
  if (replicas.length === 0) return evidence ? <ReplicationEvidence key={report.snapshot.id} report={evidence} /> : null;
  const worst = [...replicas].sort((a, b) => RANK[replicaStatus(report, a)] - RANK[replicaStatus(report, b)])[0]!;
  const ws = replicaStatus(report, worst);
  const finding = worstFinding(report, (f) => f.facts?.signal_slot === "replica-lag");
  const lead = finding ? t("ui.beyond_time.finding_lead", { title: finding.title }) : t("ui.beyond_time.replication.recorded");
  return (
    <section className="io-panel">
      <div className="io-head">
        <h4>{t("ui.beyond_time.replication.title")}</h4>
      </div>
      <p className={`beyond-lead ${ws}`}>{lead}</p>
      <div className="io-table" role="table" aria-label={t("ui.beyond_time.replication.label")}>
        {replicas.map((r) => (
          <IoRow key={`${r.role}:${r.name}`} className="repl">
            <span className="io-name" role="cell">
              <i className={`sig-dot ${replicaStatus(report, r)}`} aria-hidden />
              <span className="io-file">{r.name}</span>
              <span className="io-kind">{roleLabel(r.role)}</span>
            </span>
            <span className="io-cell" role="cell">
              {[replicaState(r), r.sync].filter(Boolean).join(" · ") || "—"}
            </span>
            <span className="io-cell" role="cell">
              {[
                r.lag_seconds != null ? t("ui.beyond_time.replication.behind", { duration: duration(r.lag_seconds * 1000) }) : null,
                r.lag_bytes != null ? (r.role === "slot" ? t("ui.beyond_time.replication.kept", { size: bytes(r.lag_bytes) }) : t("ui.beyond_time.replication.to_apply", { size: bytes(r.lag_bytes) })) : null,
                r.unsent_bytes ? t("ui.beyond_time.replication.unsent", { size: bytes(r.unsent_bytes) }) : null,
                r.error,
              ]
                .filter(Boolean)
                .join(" · ") || "—"}
            </span>
          </IoRow>
        ))}
      </div>
      {evidence && <ReplicationEvidence key={report.snapshot.id} report={evidence} />}
    </section>
  );
}

// ── table hot spots ─────────────────────────────────────────────────────────────────────────────

/** Table evidence stays in the header, around the shared constraint status. */
export function TableSignalFacts({ report, table, facts, statistics }: TableSignalProps & { facts?: ReactNode; statistics?: ReactNode }) {
  const { snapshot } = report;
  const untrusted = snapshot.constraints.filter((c) => c.schema === table.schema && c.table === table.name);
  return <>
    {facts}
    {untrusted.length > 0 && (
      <TableFact
        label={constraintLabel(snapshot.server.engine)}
        value={t("ui.beyond_time.constraints.count", { n: untrusted.length })}
        warn={tableSignalWarning(report, table, (f) => (f.facts?.catalog_refs ?? []).some((ref) => ref.kind === "constraint"))}
        detail={untrusted.map((c) => c.name).join(", ")}
      />
    )}
    {statistics}
  </>;
}

// ── finding evidence ────────────────────────────────────────────────────────────────────────────

const CHURN = ["new-connections", "session-length", "sessions-abandoned", "pooled-reuse", "thread-cache-misses", "aborted-connects", "aborted-clients"];

/** The data behind server and object findings, which have no query to show. */
export function SignalEvidence({ report, finding, nativeEvidence }: FindingEvidenceProps & { nativeEvidence?: ReactNode }) {
  const { snapshot } = report;
  const p = snapshot.pressure ?? null;
  switch (finding.facts?.signal_slot) {
    case "slow-storage":
      return p?.files?.length ? (
        <section>
          <h3>{t("ui.beyond_time.evidence")}</h3>
          <StorageLatency files={p.files} engine={snapshot.server.engine} report={report} compact />
        </section>
      ) : null;
    case "replica-lag":
      return p?.replicas?.length || sectionBody(report, "shared", "replication") ? (
        <section>
          <h3>{t("ui.beyond_time.evidence")}</h3>
          <Replication replicas={p?.replicas ?? []} report={report} />
        </section>
      ) : null;
    case "connection-churn": {
      const signals = (p?.signals ?? []).filter((s) => CHURN.includes(s.key));
      return signals.length ? (
        <section>
          <h3>{t("ui.beyond_time.evidence")}</h3>
          <div className="signal-grid compact">
            {signals.map((s) => (
              <SignalTile key={s.key} signal={s} />
            ))}
          </div>
        </section>
      ) : null;
    }
    default:
      return nativeEvidence ?? null;
  }
}
