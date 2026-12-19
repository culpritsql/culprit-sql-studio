import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";
import type { ObservedProbeAttempt, ProviderAcquisitionReport } from "../acquisition";
import type { ConnectionSettings } from "../../gen/ConnectionSettings";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { ImportCandidate } from "../../gen/ImportCandidate";
import type { ImportSelection } from "../../gen/ImportSelection";
import type { ImportSource } from "../../gen/ImportSource";
import type { SkippedImport } from "../../gen/SkippedImport";
import type { NewConnection } from "../../gen/NewConnection";
import type { ParsedConnection } from "../../gen/ParsedConnection";
import type { SshConfig } from "../../gen/SshConfig";
import type { ServerInfo } from "../../gen/ServerInfo";
import type { Engine } from "../../gen/Engine";
import { ownedRequests, type Invoke } from "../owned-requests";
import { decodeDesktopAttempt, requireProbe } from "../provider-acquisition";

export interface ConnectionsApi {
  connections(): Promise<ConnectionInfo[]>;
  /** What `input` connects to, read as `engine` wherever the text leaves the engine open. */
  parseConnection(input: string, engine: Engine | null, ssh?: boolean): Promise<ParsedConnection>;
  testConnection(input: NewConnection, signal?: AbortSignal, acquisition?: (report: ProviderAcquisitionReport) => void, askedFor?: boolean): Promise<ServerInfo>;
  setConnectionSettings(target: SavedConnectionTarget, settings: ConnectionSettings): Promise<ConnectionInfo>;
  testConnectionSettings(target: SavedConnectionTarget, settings: ConnectionSettings, signal?: AbortSignal, acquisition?: (report: ProviderAcquisitionReport) => void, askedFor?: boolean): Promise<ServerInfo>;
  addConnection(input: NewConnection): Promise<ConnectionInfo>;
  removeConnection(target: SavedConnectionTarget): Promise<void>;
  renameConnection(target: SavedConnectionTarget, next: string): Promise<ConnectionInfo>;
  validatePasswordTarget(target: SavedConnectionTarget): Promise<void>;
  setPassword(target: SavedConnectionTarget, password: string): Promise<ConnectionInfo>;
  setSsh(target: SavedConnectionTarget, ssh: SshConfig | null): Promise<ConnectionInfo>;
  testSsh(target: SavedConnectionTarget, ssh: SshConfig | null, signal?: AbortSignal, acquisition?: (report: ProviderAcquisitionReport) => void, askedFor?: boolean): Promise<ServerInfo>;
  importCandidates(source: ImportSource | null): Promise<ImportCandidate[]>;
  importSkipped?(): Promise<SkippedImport[]>;
  importConnections(items: ImportSelection[]): Promise<ConnectionInfo[]>;
  /** The log scans read the statements from when the database keeps none (SQLite); null stops. */
  setQueryLog(target: SavedConnectionTarget, path: string | null): Promise<ConnectionInfo>;
}

export function desktopConnections(invoke: Invoke): ConnectionsApi {
  const connectionTests = ownedRequests(invoke, "begin_connection_test", "cancel_connection_test");
  return {
    connections: () => invoke("connections"),
    parseConnection: (input, engine, ssh = false) => invoke("parse_connection", { input, engine, ssh }),
    testConnection: async (input, signal, acquisition, askedFor) => requireProbe(
      decodeDesktopAttempt<ObservedProbeAttempt>(await connectionTests<unknown>("test_connection", { input, askedFor }, signal)), acquisition,
    ),
    setConnectionSettings: (connection, settings) => invoke("set_connection_settings", { target: savedConnectionTarget(connection), settings }),
    testConnectionSettings: async (connection, settings, signal, acquisition, askedFor) => requireProbe(
      decodeDesktopAttempt<ObservedProbeAttempt>(await connectionTests<unknown>("test_connection_settings", { target: savedConnectionTarget(connection), settings, askedFor }, signal)), acquisition,
    ),
    addConnection: (input) => invoke("add_connection", { input }),
    removeConnection: (connection) => invoke("remove_connection", { target: savedConnectionTarget(connection) }),
    renameConnection: (connection, next) => invoke("rename_connection", { target: savedConnectionTarget(connection), new: next }),
    validatePasswordTarget: (connection) => invoke("validate_password_target", { target: savedConnectionTarget(connection) }),
    setPassword: (connection, password) => invoke("set_password", { target: savedConnectionTarget(connection), password }),
    setSsh: (connection, ssh) => invoke("set_ssh", { target: savedConnectionTarget(connection), ssh }),
    testSsh: async (connection, ssh, signal, acquisition, askedFor) => requireProbe(
      decodeDesktopAttempt<ObservedProbeAttempt>(await connectionTests<unknown>("test_ssh", { target: savedConnectionTarget(connection), ssh, askedFor }, signal)), acquisition,
    ),
    importCandidates: (source) => invoke("import_candidates", { source }),
    importSkipped: () => invoke("import_skipped"),
    importConnections: (items) => invoke("import_connections", { items }),
    setQueryLog: (connection, path) => invoke("set_query_log", { target: savedConnectionTarget(connection), path }),
  };
}
