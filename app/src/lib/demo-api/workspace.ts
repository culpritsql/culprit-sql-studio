import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { Report } from "../../gen/Report";
import type { SshConfig } from "../../gen/SshConfig";
import type { SavedConnectionTarget } from "../saved-target";
import { DemoSshTargets } from "../demo-ssh";
import { demoSecurityInfo } from "../demo-security";
import { type Ability, admitEngine, can, connectFacts, engineLabel, refusal, unsupportedEngineMessage } from "../engines";
import { t } from "../i18n";
import { delay, unsupported } from "./availability";

/** The error the desktop app gives for a connection name it doesn't have. */
function noConnection(name: string) {
  return { code: "not_found", message: t("ui.demo_api.no_connection", { name }), hint: null };
}

function routeChanged() {
  return { code: "query_failed", message: t("ui.scan_recovery.route_changed"), hint: null, detail: { "collection-stopped": "source-changed" } };
}

/** A demo fixture must describe the scan it replays. */
export function demoScanRequest(snapshot: Report["snapshot"]) {
  if (!snapshot.scan_request) throw new Error(`Demo fixture ${snapshot.connection} is missing scan_request`);
  return snapshot.scan_request;
}

function reportSummary({ snapshot, summary }: Report): ConnectionInfo["last_report"] {
  return {
    format: snapshot.format,
    id: snapshot.id,
    taken_at: snapshot.taken_at,
    opportunities: summary.opportunities,
    headline: summary.headline,
    takeaway: summary.takeaway ?? null,
    headline_message: summary.headline_message,
    takeaway_message: summary.takeaway_message,
    window_minutes: demoScanRequest(snapshot).window_minutes,
    product: snapshot.server.product,
    no_workload: snapshot.workload ? null : (summary.no_workload ?? t("ui.demo_api.no_query_history")),
  };
}

function initialConnection(report: Report): ConnectionInfo {
  const engine = report.snapshot.server.engine;
  const facts = admitEngine(engine);
  const auth = facts?.abilities.sign_in ? "password" : "none";
  return {
    security: facts ? demoSecurityInfo(engine, "localhost", auth) : undefined,
    name: report.snapshot.connection,
    engine,
    environment: report.snapshot.environment,
    host: facts?.connect.file ? report.snapshot.server.database : "localhost",
    port: facts?.default_port ?? null,
    database: report.snapshot.server.database,
    user: null,
    auth,
    preference_scope: `demo-${report.snapshot.connection}`,
    has_secret: auth === "password",
    display: report.snapshot.server.database,
    agent_access: "stats",
    // Reproduce the saved log path when the desktop took statements from a log.
    query_log: report.snapshot.workload?.log != null ? "log/development.log" : null,
    last_report: reportSummary(report),
  };
}

type WorkspaceOptions = {
  firstRun?: boolean;
  waitForScan?: () => Promise<void>;
};

/** One demo owns both the displayed connections and the latest report behind each card. */
export function demoWorkspace(reports: readonly Report[], { firstRun, waitForScan = () => delay(900) }: WorkspaceOptions = {}) {
  let connections = firstRun ? [] : reports.map(initialConnection);
  const samples = new Map(reports.map((report) => [report.snapshot.connection, report]));
  const aliases = new Map<string, string>();
  const sshTargets = new DemoSshTargets();
  const byAlias = (name: string) => connections.find((row) => row.name === name);
  const reportName = (name: string) => aliases.get(name) ?? name;
  const byConnection = (name: string) => byAlias(name)?.last_report ? samples.get(reportName(name)) ?? null : null;

  /** A displayed scan can only use the samples recorded for that exact report. */
  function displayedReport(name: string, reportId: string): Report | null {
    const report = byConnection(name);
    return reportId && report?.snapshot.id === reportId ? report : null;
  }

  function knownConnection(name: string, ability?: Ability) {
    const connection = byAlias(name);
    if (!connection) return undefined;
    if (!admitEngine(connection.engine)) {
      throw { code: "unsupported", message: unsupportedEngineMessage(connection.engine), hint: null };
    }
    if (ability && !can(connection.engine, ability)) throw refusal(connection.engine, ability);
    return connection;
  }

  function savedConnection({ name, preference_scope }: SavedConnectionTarget, lookup = knownConnection) {
    const current = lookup(name);
    if (!current) throw noConnection(name);
    if (!preference_scope || current.preference_scope !== preference_scope) throw routeChanged();
    return current;
  }

  function editConnection(target: SavedConnectionTarget, edit: (current: ConnectionInfo) => ConnectionInfo) {
    const current = savedConnection(target);
    const updated = edit(current);
    connections = connections.map((row) => row === current ? updated : row);
    return updated;
  }

  function removeConnection(target: SavedConnectionTarget) {
    // Removing an orphaned connection does not require the engine to be installed.
    const current = savedConnection(target, byAlias);
    connections = connections.filter((row) => row !== current);
  }

  function renameConnection(target: SavedConnectionTarget, next: string) {
    return editConnection(target, (current) => {
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(next)) throw { code: "invalid_input", message: t("ui.demo_api.invalid_name", { name: next }), hint: null };
      if (byAlias(next)) throw { code: "invalid_input", message: t("ui.demo_api.connection_exists", { name: next }), hint: null };
      aliases.set(next, reportName(current.name));
      return { ...current, name: next };
    });
  }

  /** Revalidate after the simulated read, including a jump-host change that was later reversed. */
  async function scan(target: SavedConnectionTarget, select: (report: Report | null) => Report | null): Promise<Report> {
    const current = sshTargets.capture(savedConnection(target));
    await waitForScan();
    if (!current()) throw routeChanged();
    const name = reportName(savedConnection(target).name);
    const report = select(samples.get(name) ?? null);
    if (!report) return unsupported();
    const scanned = { ...report, snapshot: { ...report.snapshot, taken_at: new Date().toISOString() } };
    editConnection(target, (saved) => ({ ...saved, last_report: reportSummary(scanned) }));
    samples.set(name, scanned);
    return scanned;
  }

  return {
    connections: () => connections,
    addConnections(added: ConnectionInfo[]) {
      connections = [...connections, ...added];
      return added;
    },
    setSsh(target: SavedConnectionTarget, ssh: SshConfig | null) {
      return editConnection(target, (current) => {
        if (ssh && connectFacts(current.engine).file) {
          throw { code: "invalid_input", message: t("ui.demo_api.file_without_ssh", { engine: engineLabel(current.engine) }), hint: null };
        }
        return sshTargets.update(current, ssh);
      });
    },
    byConnection,
    displayedReport,
    reportName,
    knownConnection,
    savedConnection,
    editConnection,
    removeConnection,
    renameConnection,
    scan,
  };
}

export type DemoWorkspace = ReturnType<typeof demoWorkspace>;
