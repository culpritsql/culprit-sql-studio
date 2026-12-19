import { errorMessage, isArchiveWeb } from "./api";
import { admitEngine } from "./engines";
import { lastConnection } from "./report-preferences";
import { getState, loadArchives, loadConnections, notifyError, openConnection, trackWorkspaceSelection } from "./store";

/** The saved lists can refresh independently. Only the untouched home may reopen a connection. */
export async function startWorkspace(signal: AbortSignal, preloadDashboard: () => void): Promise<void> {
  // Archive web starts in Archives, whose directory read also populates the sidebar.
  if (signal.aborted || isArchiveWeb()) return;
  const stillHome = trackWorkspaceSelection();
  void loadArchives();
  const saved = await loadConnections((error) => {
    const failure = errorMessage(error);
    if (!signal.aborted && stillHome() && !failure.hint) notifyError(failure);
  });
  if (!saved || signal.aborted || !stillHome()) return;
  const state = getState();
  if (state.connections !== saved || state.view !== "connections" || state.active !== null || state.connectionsPanel !== null) return;
  const connection = lastConnection(saved);
  if (!connection) return;
  if (admitEngine(connection.engine)) preloadDashboard();
  await openConnection(connection.name);
}
