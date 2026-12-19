import type { SavedConnectionTarget } from "./saved-target";
import type { ProviderAcquisitionReport } from "./acquisition";
import type { Report } from "../gen/Report";
import type { ScanRecoveryRoute } from "../gen/ScanRecoveryRoute";
import type { NativeIdentity } from "../gen/NativeIdentity";
import { errorMessage, operationError, type Api, type ApiError } from "./api";
import { isActionable } from "./findings";
import { admitEngine } from "./engines";
import { LatestRequest } from "./requests";
import { t } from "./i18n";
import { reportMatchesSelection, samePopulation, type ReportSelection } from "./report-selection";

export type ReportState = { nativeDetail?: never } & (
  | { status: "none" }
  | { status: "loading" }
  | { status: "unsupported-engine"; engine: string }
  | { status: "ready"; report: Report; scanning: boolean; scanError: ApiError | null; scanAcquisition?: ProviderAcquisitionReport | null; scanRecovery?: ScanRecoveryRoute }
  | { status: "error"; error: ApiError; acquisition?: ProviderAcquisitionReport | null; scanRecovery?: ScanRecoveryRoute });

export function retainReportState(state: ReportState): ReportState {
  switch (state.status) {
    case "none": case "loading": return { status: state.status };
    case "unsupported-engine": return { status: state.status, engine: state.engine };
    case "error": return { status: "error", error: errorMessage(state.error), acquisition: state.acquisition, scanRecovery: state.scanRecovery };
    case "ready": return {
      status: "ready", report: state.report, scanning: state.scanning,
      scanError: state.scanError === null ? null : errorMessage(state.scanError), scanAcquisition: state.scanAcquisition, scanRecovery: state.scanRecovery,
    };
  }
}

type Context = { connections: readonly SavedConnectionTarget[]; active: string | null; windowMinutes: number; workloadPopulation: NativeIdentity | null; report: ReportState; finding: string | null };
type Update = { report: ReportState; finding?: string | null; selection?: ReportSelection };
type Client = Pick<Api, "latestReport" | "reportAt" | "scan">;
type Request = ReportSelection & { connection: SavedConnectionTarget; canPresent: () => boolean; current: () => boolean; acquisition?: ProviderAcquisitionReport; recovery?: ScanRecoveryRoute };
export type ScanErrorDisplay = { report: ReportState; nativeDetail: string };
type ReadIntent = "open" | "refresh" | "reread";

type ConnectionContext = Pick<Context, "active" | "connections">;

function displayedScope(state: ConnectionContext, name: string): string | undefined {
  return state.active === name ? state.connections.find((row) => row.name === name)?.preference_scope : undefined;
}

export function displayedConnection(state: ConnectionContext, name: string): SavedConnectionTarget | null {
  const scope = displayedScope(state, name);
  return scope ? { name, preference_scope: scope } : null;
}

export function stillDisplayed(state: ConnectionContext, target: SavedConnectionTarget): boolean {
  return displayedScope(state, target.name) === target.preference_scope;
}

/** Saved observations keep their original alias on disk; UI actions address the connection's current name. */
export function withConnectionName(report: Report, name: string): Report {
  return report.snapshot.connection === name ? report : { ...report, snapshot: { ...report.snapshot, connection: name } };
}

/** Own the complete cache → scan lifecycle. Target identity alone cannot distinguish A → B → A or two scans of A. */
export class ReportRequests {
  private readonly pendingScan = new LatestRequest();
  private readonly owner = new LatestRequest();
  private readonly display = new LatestRequest();

  constructor(private readonly options: {
    client: () => Promise<Client>;
    read: () => Context;
    publish: (update: Update) => void;
    presentFailure?: (failure: ScanErrorDisplay | null) => void;
    collected: () => Promise<unknown>;
    language: () => string;
  }) {}

  invalidate(): void {
    this.pendingScan.invalidate();
    this.owner.invalidate();
    this.retireDisplay();
  }

  retireDisplay(): void {
    this.display.invalidate();
    this.options.presentFailure?.(null);
  }

  private begin(selection: ReportSelection, foreground = false): Request | null {
    const connection = displayedConnection(this.options.read(), selection.name);
    if (!connection) return null;
    const target = { ...selection, connection, population: selection.population === null ? null : structuredClone(selection.population) };
    const code = this.options.language();
    const matches = () => {
      const current = this.options.read();
      return stillDisplayed(current, connection) && current.windowMinutes === target.windowMinutes
        && samePopulation(current.workloadPopulation, target.population) && this.options.language() === code;
    };
    if (!matches()) return null;
    this.pendingScan.invalidate();
    const owns = this.owner.start();
    const ownsDisplay = this.display.start();
    this.options.presentFailure?.(null);
    const current = () => owns() && matches();
    return { ...target, current, canPresent: () => foreground && ownsDisplay() && current() };
  }

  async open(selection: ReportSelection, intent: ReadIntent, foreground = false): Promise<void> {
    const request = this.begin(selection, foreground);
    if (!request) return;
    try {
      const client = await this.options.client();
      if (!request.current()) return;
      const saved = await client.latestReport(request.connection, request.windowMinutes, request.population);
      if (!request.current()) return;
      if (saved && this.refuseUnknownEngine(saved)) return;
      const cached = saved && reportMatchesSelection(saved, request) ? saved : null;
      if (cached) this.accept(cached, intent === "refresh", request.name);
      if (intent === "refresh" || (!cached && intent === "open")) await this.collect(client, request);
      else if (!cached) this.failed(request, { code: "not_found", message: t("ui.population_picker.cached_report_missing"), hint: null });
    } catch (error) {
      this.failed(request, error);
    }
  }

  /** A delayed credential save cannot acquire a newer scan's place, even after returning to the same target. */
  prepareScan(selection: ReportSelection, foreground: () => boolean, retry?: ScanRecoveryRoute): () => Promise<void> {
    const current = this.pendingScan.start();
    const language = this.options.language();
    const connection = displayedConnection(this.options.read(), selection.name);
    return async () => {
      if (!current() || this.options.language() !== language || !connection) return;
      if (!stillDisplayed(this.options.read(), connection)) return;
      this.pendingScan.invalidate();
      await this.scan(selection, foreground(), retry);
    };
  }

  async scan(selection: ReportSelection, foreground = false, retry?: ScanRecoveryRoute): Promise<void> {
    const request = this.begin(selection, foreground);
    if (!request) return;
    request.recovery = retry;
    this.scanning();
    try {
      const client = await this.options.client();
      if (request.current()) await this.collect(client, request);
    } catch (error) {
      this.failed(request, error);
    }
  }

  /** Verification names a sealed report, not whichever report became latest while the result was open. */
  async showVerified(selection: ReportSelection, beforeId: string, afterId: string): Promise<void> {
    const displayed = () => {
      const current = this.options.read().report;
      return current.status === "ready" && current.report.snapshot.id === beforeId;
    };
    if (!displayed()) return;
    const request = this.begin(selection);
    if (!request) return;
    const before = this.options.read().report;
    if (before.status !== "ready") return;
    const expectedPopulation = before.report.snapshot.workload?.population ?? selection.population;
    try {
      const client = await this.options.client();
      if (!request.current() || !displayed()) return;
      const report = await client.reportAt(request.connection, afterId);
      if (!request.current() || !displayed()) return;
      if (this.refuseUnknownEngine(report)) return;
      const target: ReportSelection = {
        name: selection.name, windowMinutes: report.snapshot.scan_request?.window_minutes ?? 0,
        population: report.snapshot.native_workload_selector ?? null,
      };
      if (report.snapshot.id !== afterId || target.windowMinutes !== selection.windowMinutes
        || !samePopulation(target.population, expectedPopulation) || !reportMatchesSelection(report, target)) {
        this.failed(request, { code: "invalid_input", message: t("ui.population_picker.report_scope_mismatch"), hint: null });
        return;
      }
      const selected = this.options.read().finding;
      const finding = selected && report.findings.some((value) => value.id === selected)
        ? selected : report.findings.find(isActionable)?.id ?? null;
      this.options.publish({ selection: target, report: { status: "ready", report: withConnectionName(report, target.name), scanning: false, scanError: null }, finding });
    } catch (error) {
      if (displayed()) this.failed(request, error);
    }
  }

  private scanning(): void {
    const current = this.options.read().report;
    if (current.status === "loading" || (current.status === "ready" && current.scanning && !current.scanError)) return;
    this.options.publish({ report: current.status === "ready"
      ? { ...current, scanning: true, scanError: null, scanAcquisition: null, scanRecovery: undefined } : { status: "loading" } });
  }

  private accept(report: Report, scanning: boolean, name: string): void {
    const selected = this.options.read().finding;
    const finding = selected && report.findings.some((f) => f.id === selected)
      ? selected : report.findings.find(isActionable)?.id ?? null;
    this.options.publish({ report: { status: "ready", report: withConnectionName(report, name), scanning, scanError: null }, finding });
  }

  private refuseUnknownEngine(report: Report): boolean {
    const engine = report.snapshot.server.engine;
    if (admitEngine(engine)) return false;
    this.options.publish({ report: { status: "unsupported-engine", engine }, finding: null });
    return true;
  }

  private async collect(client: Client, request: Request): Promise<void> {
    if (!request.current()) return;
    this.scanning();
    if (!request.current()) return;
    const report = await client.scan(request.connection, request.windowMinutes, request.population, (acquisition) => {
      if (request.current()) request.acquisition = acquisition;
    }, request.canPresent(), {
      retry: request.recovery,
      captured: (route) => {
        if (request.current()) request.recovery = route;
      },
    });
    if (!request.current()) return;
    if (this.refuseUnknownEngine(report)) return;
    if (!reportMatchesSelection(report, request)) {
      this.failed(request, { code: "invalid_input", message: t("ui.population_picker.report_scope_mismatch"), hint: null });
      return;
    }
    this.accept(report, false, request.name);
    // Sidebar metadata has its own request owner; a refresh failure cannot invalidate a successful scan.
    void Promise.resolve().then(() => this.options.collected()).catch(() => {});
  }

  private failed(request: Request, error: unknown): void {
    if (!request.current()) return;
    const { error: plain, nativeDetail } = operationError(error);
    const previous = this.options.read().report;
    const report: ReportState = previous.status === "ready"
      ? { ...previous, scanning: false, scanError: plain, scanAcquisition: request.acquisition ?? null, scanRecovery: request.recovery }
      : { status: "error", error: plain, acquisition: request.acquisition ?? null, scanRecovery: request.recovery };
    this.options.publish({ report });
    if (request.canPresent() && nativeDetail !== undefined) {
      this.options.presentFailure?.({ report: this.options.read().report, nativeDetail });
    }
  }
}
