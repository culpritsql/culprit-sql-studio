import { createRoot } from "react-dom/client";
import { EngineBadge, EngineBadgeLogo } from "../src/components/EngineBadge";
import type { NewConnection } from "../src/gen/NewConnection";
import type { Report } from "../src/gen/Report";
import { api } from "../src/lib/api";
import { ENGINES } from "../src/lib/engines";
import { remember } from "../src/lib/prefs";
import { loadConnections, openConnection } from "../src/lib/store";
import { installSeventhProfile, seventh, unknownEngine } from "../src/test/seventh-engine";
import { engineBadgeLogo } from "../src/views/engine-registry";

export function showBadges() {
  installSeventhProfile();
  const element = document.createElement("section");
  Object.assign(element.style, { position: "fixed", left: "24px", top: "24px", zIndex: "100" });
  document.body.append(element);
  createRoot(element).render(
    <div data-testid="badge-samples" style={{
      width: 540, padding: 24, background: "var(--surface)", border: "1px solid var(--border)",
      borderRadius: 10, color: "var(--text)", fontFamily: "var(--sans)", fontSize: 14,
    }}>
      <EngineBadgeLogo value={engineBadgeLogo}>
        {(["sm", "md"] as const).map((size) =>
          <div key={size} style={{ display: "grid", gridTemplateColumns: "68px repeat(3, 1fr)", gap: 12, margin: "12px 0", alignItems: "center" }}>
            <span>{size === "sm" ? "Small" : "Medium"}</span>
            <span style={{ display: "flex", gap: 8, alignItems: "center" }}><EngineBadge engine="mssql" size={size} /> SQL Server</span>
            <span style={{ display: "flex", gap: 8, alignItems: "center" }}><EngineBadge engine={seventh} environment="production" size={size} /> Seventh</span>
            <span style={{ display: "flex", gap: 8, alignItems: "center" }}><EngineBadge engine="postgres" size={size} /> PostgreSQL</span>
          </div>,
        )}
      </EngineBadgeLogo>
    </div>,
  );
}

export function saveSeventhSelection() {
  installSeventhProfile();
  ENGINES.push(seventh);
  remember("culprit.new.engine", seventh);
}

export async function openFixtureWorkspace(unsupportedReport = false) {
  const client = await api();
  const name = "sample-seventh";
  installSeventhProfile();
  const connections = await client.connections();
  const original = connections.find((c) => c.name === "pg-demo")!;
  const sample = (await client.latestReport(original.name, 10080, null))!;
  const [dashboard, binding] = await client.dashboard(original.name, 10080, sample.snapshot.id);
  const snapshot = sample.snapshot;
  const table = { ...snapshot.tables[0]!, schema: "observed", name: "orders", storage: null, last_analyze: null };
  const report: Report = {
    findings: [], locked: [], assessments: [], index_configuration: [], indexed_views: [], change_capture: {},
    source_acquisitions: [], performance_counters: [],
    summary: { ...sample.summary, opportunities: 0, table_ddls: [] },
    snapshot: {
      ...snapshot, connection: name, server: {
        ...snapshot.server, engine: unsupportedReport ? unknownEngine : seventh, product: "Seventh",
        capabilities: [], missing: [],
      },
      tables: [table], indexes: [], columns: [], statistics: [], waits: [], pressure: null, resources: [],
      observations: [], sources: [], workload: null, constraints: [], histograms: null,
      deadlocks: null, notes: [], settings: [], foreign_keys: [], identity: undefined, scan_request: snapshot.scan_request && {
        ...snapshot.scan_request, collect_native_failures: false, collect_request_memory: false,
        collect_session_memory: false,
      },
    },
  };
  client.connections = async () => [...connections, { ...original, name, engine: seventh, auth: "none", last_report: null }];
  client.latestReport = async () => report;
  client.scan = async () => report;
  client.waits = async () => null;
  client.dashboard = async () => [{
    ...dashboard, connection: name, headline: "No recorded health signals", attention: [],
    tiles: dashboard.tiles.map((tile) => tile.key === "health" ? { ...tile, status: "good", items: [] } : tile),
  }, binding];
  await loadConnections();
  await openConnection(name, { rescan: false });
}

export const connectionRequests: { tested: NewConnection[]; saved: NewConnection[] } = { tested: [], saved: [] };

export async function installParsedEngine(known: boolean) {
  const client = await api();
  const connections = await client.connections();
  const original = connections.find((c) => c.name === "pg-demo")!;
  const sample = (await client.latestReport(original.name, 10080, null))!;
  if (known) saveSeventhSelection();
  client.parseConnection = async () => ({
    engine: known ? seventh : unknownEngine, host: "localhost", port: null, database: "orders",
    user: null, auth: "none", has_password: false, display: "orders", suggested_name: "sample-orders",
    environment: "development", security: original.security && {
      ...original.security, settings: { ...original.security.settings, ca_certificate: "/tmp/example-ca.pem", certificate_hostname: "example.test", trust_server_certificate: true },
    },
  });
  client.testConnection = async (input) => { connectionRequests.tested.push(input); return sample.snapshot.server; };
  client.addConnection = async (input) => { connectionRequests.saved.push(input); return original; };
}

export async function installUnsupportedCandidates() {
  const client = await api();
  const [discovered, imported] = await Promise.all([client.discoverAzure([]), client.importCandidates(null)]);
  const discovery = discovered.items[0]!;
  const local = imported[0]!;
  client.discoverAzure = async () => ({
    ...discovered, items: [{ ...discovery, engine: unknownEngine, alias: "future-cloud", saved_as: null }],
  });
  client.importCandidates = async () => [{ ...local, engine: unknownEngine, alias: "future-local", saved_as: null }];
}
