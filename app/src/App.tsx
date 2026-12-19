import { admitEngine, evidencePresentation } from "./lib/engines";
import { EngineBoundary, EngineRefusal } from "./components/EngineBoundary";
import { t, useLanguage } from "./lib/i18n";
import { ScanFailure, scanFailureSummary, scanNeedsVerification } from "./components/ScanFailure";
import { lazy, Suspense, useEffect, useState, type ReactNode } from "react";
import { RefreshCw } from "lucide-react";
import { CommandPalette } from "./components/CommandPalette";
import { ScreenshotButton } from "./components/ScreenshotButton";
import { SignInDialog } from "./components/SignInDialog";
import { Sidebar } from "./components/Sidebar";
import { CONNECTION_VIEWS, PLANS_KEY } from "./components/sidebar/WorkspaceNav";
import { WindowPicker } from "./components/WindowPicker";
import { PopulationPicker } from "./components/PopulationPicker";
import { editorScope } from "./lib/editor-tabs";
import { ago, when, windowSpan } from "./lib/format";
import { keys } from "./lib/keys";
import { environmentLabel } from "./lib/environments";
import { useHotkeys } from "./lib/hotkeys";
import { installPlanPaste } from "./lib/plans";
import { currentReport, getState, lastConnection, loadArchives, loadConnections, notifyError, onScanFailureDisplay, openConnection, scan, setState, showConnections, useStore, workspaceOf, type View } from "./lib/store";
import { Spinner } from "./components/ui/Spinner";
import { Connections } from "./views/Connections";
import { EditConnectionButton } from "./views/connections/ConnectionSettingsDialog";
import { Live, openDeadlockGraphs } from "./views/Live";
import { Overview } from "./views/Overview";
import { Queries } from "./views/Queries";
import { Schema } from "./views/Schema";
import { PasswordNeeded } from "./components/PasswordNeeded";
import { DashboardSkeleton } from "./components/DashboardSkeleton";
import { startUpdateChecks } from "./lib/updates";
import { workloadSource, windowUnknown } from "./lib/rates";
import { errorMessage, isArchiveWeb } from "./lib/api";
import type { ScanErrorDisplay } from "./lib/report-requests";
import { queryHistoryEmptyState } from "./lib/query-history";

const Editor = lazy(() => import("./views/Editor"));
// Where a connection opens; its skeleton (and stylesheet) are in the main bundle so the grid never jumps.
const Dashboard = lazy(() => import("./views/Dashboard"));
// Statements coding agents want to run; loaded after first paint, polls only in the desktop app.
const ApprovalDialog = lazy(() => import("./components/ApprovalDialog"));
const Archives = lazy(() => import("./views/Archives"));
const Plans = lazy(() => import("./views/Plans").then((m) => ({ default: m.Plans })));

function viewTitle(view: View): string {
  switch (view) {
    case "dashboard":
      return t("ui.common.view.dashboard");
    case "overview":
      return t("ui.common.view.findings");
    case "queries":
      return t("ui.common.view.queries");
    case "live":
      return t("ui.common.view.live");
    case "schema":
      return t("ui.common.view.schema");
    case "editor":
      return t("ui.common.view.editor");
    case "plans":
      return t("ui.common.view.plans");
    case "connections":
      return t("ui.common.view.connections");
    case "archives":
      return t("ui.archives.title");
  }
}

/** The sources a scan's query history comes from; when one is missing, its reason says why there is no workload. */



export function App() {
  // A new language re-renders the whole app: every component words itself with t() as it renders.
  useLanguage();
  const view = useStore((s) => s.view);
  const active = useStore((s) => s.active);
  const environment = useStore((s) => s.connections.find((c) => c.name === s.active)?.environment);
  const unsupportedEngine = useStore((s) => s.report.status === "unsupported-engine" ? s.report.engine : null);
  const palette = useStore((s) => s.palette);
  const toast = useStore((s) => s.toast);
  const [scanFailure, setScanFailure] = useState<ScanErrorDisplay | null>(null);
  const connectionListFailure = useStore((s) => s.connectionListFailure);
  useEffect(() => onScanFailureDisplay(setScanFailure), []);

  useEffect(() => installPlanPaste(() => getState().view), []);
  useEffect(() => isArchiveWeb() ? undefined : startUpdateChecks(), []);
  // Saved archives sit in the sidebar beside connections; a host without any lists none.
  useEffect(() => { void loadArchives(); }, []);

  useEffect(() => {
    if (isArchiveWeb()) {
      // The read-only web archive opens on its estate: there is nothing to scan from here.
      if (getState().view === "connections") setState({ view: "archives", archiveMode: "fleet" });
      return;
    }
    let cancelled = false;
    loadConnections().then((connections) => {
      if (cancelled || getState().active !== null || getState().view !== "connections") return;
      const last = lastConnection();
      const connection = connections.find((c) => c.name === last);
      if (connection) {
        // The dashboard is where it opens: fetch its code alongside the cached report, not after it.
        if (admitEngine(connection.engine)) void import("./views/Dashboard").catch(() => {});
        return openConnection(connection.name);
      }
    }, (error) => {
      const failure = errorMessage(error);
      if (!cancelled && !failure.hint) notifyError(failure);
    }).catch((error) => {
      if (!cancelled) notifyError(errorMessage(error));
    });
    return () => { cancelled = true; };
  }, []);

  useHotkeys({
    "mod+k": () => setState((s) => ({ palette: !s.palette })),
    "mod+r": () => {
      const workspace = workspaceOf(getState());
      if (workspace.kind === "connection") scan(workspace.name);
    },
    ...Object.fromEntries(
      CONNECTION_VIEWS.map((item) => [
        item.key,
        () => {
          // An open archive has none of a connection's views; its own two are in the sidebar.
          if (workspaceOf(getState()).kind === "connection") setState({ view: item.view });
        },
      ]),
    ),
    [PLANS_KEY]: () => setState({ view: "plans" }),
    Escape: () => {
      if (getState().palette) setState({ palette: false });
    },
  });

  const showRefusal = unsupportedEngine !== null && view !== "connections" && view !== "archives" && view !== "plans";
  return (
    <div className="shell">
      <Sidebar />
      <main className={`main ${view !== "connections" && view !== "archives" && environment === "production" ? "is-production" : ""}`}>
        {!showRefusal && view !== "connections" && view !== "archives" && <TopBar />}
        <div className="view">
          <EngineBoundary key={JSON.stringify([view, active])}>
            {showRefusal ? (
              <EngineRefusal engine={unsupportedEngine}>
                <button type="button" className="btn" onClick={() => showConnections()}>{viewTitle("connections")}</button>
              </EngineRefusal>
            ) : view === "archives" ? (
              <Suspense fallback={<div className="empty"><div className="spinner" /></div>}><Archives /></Suspense>
            ) : view === "plans" ? (
              <Suspense fallback={<div className="empty"><div className="spinner" /></div>}>
                <Plans />
              </Suspense>
            ) : view === "connections" || !active ? (
              <>
                {connectionListFailure?.hint && (
                  <div className="notice error" role="alert">
                    <div><b>{connectionListFailure.message}</b><div>{connectionListFailure.hint}</div></div>
                  </div>
                )}
                <Connections />
              </>
            ) : (
              <Workspace view={view} name={active} scanFailure={scanFailure} />
            )}
          </EngineBoundary>
        </div>
      </main>
      {palette && <CommandPalette openDeadlocks={openDeadlockGraphs} />}
      {!isArchiveWeb() && <>
        <SignInDialog />
        <Suspense fallback={null}>
          <ApprovalDialog />
        </Suspense>
      </>}
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}

function TopBar() {
  const active = useStore((s) => s.active);
  const view = useStore((s) => s.view);
  const environment = useStore((s) => s.connections.find((c) => c.name === s.active)?.environment);
  const report = useStore((s) => (s.report.status === "ready" ? s.report : null));
  const engine = useStore((s) => s.connections.find((c) => c.name === s.active)?.engine);
  const w = report?.report.snapshot.workload;
  const populations = useStore((s) => s.populationCatalog);
  const selectedPopulation = useStore((s) => s.workloadPopulation);
  // A native population catalog keeps the source's window control available even when the default has no workload.
  // An application's log covers its own period.
  const windowed = w ? w.windowed && w.log == null : engine != null && evidencePresentation(engine).workload_windowed_by_default && (!report || populations !== null);
  const noHistory = report ? queryHistoryEmptyState(report.report) : null;
  const showsWorkload = view === "dashboard" || view === "overview" || view === "queries" || view === "schema";
  if (view === "plans") {
    return (
      <header className="topbar" data-tauri-drag-region>
        <h1>{viewTitle(view)}</h1>
        <span className="context">{t("ui.app.plans_context")}</span>
        <span className="spacer" />
        <ScreenshotButton />
      </header>
    );
  }
  return (
    <header className="topbar" data-tauri-drag-region>
      <h1>{viewTitle(view)}</h1>
      {showsWorkload && <PopulationPicker connection={active} catalog={populations} selected={selectedPopulation} actual={w?.population ?? null} />}
      {showsWorkload && windowed && <WindowPicker coveredHours={w?.window_hours ?? null} source={w ? workloadSource(w) : null} />}
      {showsWorkload && w?.log != null && (
        <span
          className="context"
          title={
            !w.window_start
              ? t("ui.app.log_title", { log: w.log })
              : w.window_end
                ? t("ui.app.log_title_range", { log: w.log, from: when(w.window_start).full, to: when(w.window_end).full })
                : t("ui.app.log_title_from", { log: w.log, from: when(w.window_start).full })
          }
        >
          {(w.window_hours == null || windowUnknown(w))
            ? t("ui.app.log_no_timestamps", { source: workloadSource(w) })
            : t("ui.app.log_window", { source: workloadSource(w), window: windowSpan(w.window_hours) })}
        </span>
      )}
      {showsWorkload && report && !w && (
        <span className="context" title={noHistory?.sourceReason ?? noHistory?.detail ?? t("ui.app.no_statement_statistics")}>
          {noHistory?.kind === "choose-group" ? noHistory.detail : t("ui.app.no_query_history")}
        </span>
      )}
      {showsWorkload && !windowed && w && w.log == null && (
        <span
          className="context"
          title={
            w.window_start
              ? t("ui.app.cumulative_title_since", { time: when(w.window_start).full })
              : t("ui.app.cumulative_title")
          }
        >
          {w.window_start
            ? t("ui.app.cumulative_since", { source: workloadSource(w), time: when(w.window_start).short })
            : t("ui.app.cumulative_since_reset", { source: workloadSource(w) })}
        </span>
      )}
      {environment && (
        <span
          className={`env-chip env-${environment}`}
          title={
            environment === "production"
              ? t("ui.app.production_title")
              : t("ui.app.environment_connection", { environment })
          }
        >
          {environmentLabel(environment)}
        </span>
      )}
      <span className="spacer" />
      <ScanStatus />
      <ScreenshotButton />
    </header>
  );
}

/** When the open report was read; clicking scans again (⌘R does the same). */
function ScanStatus() {
  const active = useStore((s) => s.active);
  const report = useStore(currentReport);
  const scanning = useStore((s) => (s.report.status === "ready" && s.report.scanning) || s.report.status === "loading");
  if (!active) return null;
  return (
    <button type="button" className="scan-status" onClick={() => scan(active)} title={keys(t("ui.sidebar.rescan_title"))}>
      {scanning ? <Spinner /> : <RefreshCw size={13} aria-hidden />}
      {scanning ? t("ui.sidebar.scanning") : report ? t("ui.sidebar.scanned", { ago: ago(report.snapshot.taken_at) }) : t("ui.sidebar.scan")}
    </button>
  );
}

function Workspace({ view, name, scanFailure }: { view: View; name: string; scanFailure: ScanErrorDisplay | null }) {
  const state = useStore((s) => s.report);
  const nativeDetail = scanFailure?.report === state ? scanFailure.nativeDetail : undefined;
  const connection = useStore((s) => s.connections.find((c) => c.name === name));
  if (state.status === "unsupported-engine") return null;
  if (view === "live") return <Live connection={name} />;
  if (view === "editor" && connection) {
    return (
      <Suspense fallback={<div className="empty"><div className="spinner" /></div>}>
        <Editor key={JSON.stringify([editorScope(connection), connection.preference_scope])} connection={connection} />
      </Suspense>
    );
  }
  if (state.status === "loading" || state.status === "none") return view === "dashboard" ? <DashboardSkeleton /> : <Loading />;
  if (state.status === "error") {
    if (!scanNeedsVerification(state.error) && connection?.auth === "password" && (state.error.code === "auth_failed" || !connection.has_secret)) {
      return <PasswordNeeded connection={connection} message={state.error.message} nativeDetail={nativeDetail} />;
    }
    return <ScanFailure key={name} layout="page" name={name} error={state.error} nativeDetail={nativeDetail} recoveryRoute={state.scanRecovery}
      actions={connection && <EditConnectionButton connection={connection} />} />;
  }
  const report = state.report;
  let content: ReactNode;
  if (view === "dashboard" && connection) {
    content = (
      <Suspense fallback={<DashboardSkeleton />}>
        <Dashboard key={name} report={report} connection={connection} />
      </Suspense>
    );
  } else if (view === "queries") {
    content = <Queries report={report} />;
  } else if (view === "schema") {
    content = <Schema report={report} />;
  } else {
    content = <Overview report={report} />;
  }
  return (
    <>
      {state.scanError && (
        <details className="saved-scan-notice">
          <summary>{t("ui.scan_recovery.saved", { time: when(report.snapshot.taken_at).full })}
            <span className="saved-scan-reason">{scanNeedsVerification(state.scanError) ? t("ui.scan_recovery.paused") : scanFailureSummary(state.scanError)}</span>
          </summary>
          <ScanFailure key={name} layout="inline" name={name} error={state.scanError} nativeDetail={nativeDetail} recoveryRoute={state.scanRecovery} />
        </details>
      )}
      {content}
    </>
  );
}

function Loading() {
  return (
    <div className="overview">
      <div className="ov-list" style={{ padding: 18, gap: 12, display: "flex", flexDirection: "column" }}>
        <div className="skeleton" style={{ height: 26, width: "45%" }} />
        <div className="skeleton" style={{ height: 16, width: "80%" }} />
        <div className="skeleton" style={{ height: 58 }} />
        {[0, 1, 2, 3, 4].map((i) => (
          <div key={i} className="skeleton" style={{ height: 52, opacity: 1 - i * 0.15 }} />
        ))}
      </div>
      <div className="empty">
        <div className="spinner" />
        {t("ui.app.reading_statistics")}
      </div>
    </div>
  );
}
