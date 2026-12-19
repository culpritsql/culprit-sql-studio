import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { ScanRecoveryRoute } from "../../gen/ScanRecoveryRoute";
import type { ScanRecoveryStatus } from "../../gen/ScanRecoveryStatus";
import type { SavedAdmissionTarget } from "../../gen/SavedAdmissionTarget";
import type { ObservedScanAttempt, ProviderAcquisitionReport } from "../acquisition";
import type { Dashboard } from "../../gen/Dashboard";
import type { Drift } from "../../gen/Drift";
import type { IndexAdvice } from "../../gen/IndexAdvice";
import type { ExportFile } from "../../gen/ExportFile";
import type { ExportFormat } from "../../gen/ExportFormat";
import type { ExportOptions } from "../../gen/ExportOptions";
import type { NativeIdentity } from "../../gen/NativeIdentity";
import type { Report } from "../../gen/Report";
import type { Verification } from "../../gen/Verification";
import type { Invoke } from "../owned-requests";
import { decodeDesktopAttempt, requireScan } from "../provider-acquisition";

export type ReportConnection = Pick<ConnectionInfo, "name" | "preference_scope">;

export interface ReportsApi {
  scanRecoveryStatus(route: ScanRecoveryRoute): Promise<ScanRecoveryStatus>;
  acknowledgeScanQuiescence(original: SavedAdmissionTarget, observationId: string, sourceQuiescent: true): Promise<void>;
  latestReport(target: ReportConnection, windowMinutes: number | null, population: NativeIdentity | null): Promise<Report | null>;
  reportAt(target: ReportConnection, reportId: string): Promise<Report>;
  scan(target: ReportConnection, windowMinutes: number | null, population: NativeIdentity | null, acquisition?: (report: ProviderAcquisitionReport) => void, askedFor?: boolean, recovery?: ScanRecovery): Promise<Report>;
  brief(name: string, reportId: string, findingId: string): Promise<string>;
  /** What differs between the latest scans of two connections of the same engine. */
  drift(a: string, b: string): Promise<Drift>;
  /** The index advisor for the displayed report: indexes to add, to clean up, and tables to look at. */
  indexAdvice(name: string, reportId: string): Promise<IndexAdvice>;
  /** The dashboard for the latest report with this window (no live read; the app polls sessions itself). */
  dashboard(name: string, windowMinutes: number | null, reportId?: string): Promise<[Dashboard, string | null]>;
  /** Re-scan and compare with the displayed exact report, finding by finding. */
  verifyFindings(target: ReportConnection, reportId: string, ids: string[], askedFor?: boolean): Promise<Verification>;
  exportFinding(name: string, reportId: string, findingId: string, format: ExportFormat, options: ExportOptions): Promise<ExportFile>;
}

type ScanRecovery = { retry?: ScanRecoveryRoute; captured(route: ScanRecoveryRoute): void };

export function desktopReports(invoke: Invoke): ReportsApi {
  return {
    scanRecoveryStatus: (route) => invoke("scan_recovery_status", { route }),
    acknowledgeScanQuiescence: (original, observationId, sourceQuiescent) => invoke("acknowledge_scan_quiescence", { original, observationId, sourceQuiescent }),
    latestReport: (target, windowMinutes, population) => invoke("latest_report", { target, windowMinutes, population }),
    reportAt: (target, reportId) => invoke("report_at", { target, reportId }),
    scan: async (target, windowMinutes, population, acquisition, askedFor, recovery) => {
      const { recovery_route: route, ...wire } = await invoke<ObservedScanAttempt & { recovery_route?: ScanRecoveryRoute }>(
        "scan", { target, windowMinutes, population, askedFor, retry: recovery?.retry },
      );
      if (route) recovery?.captured(route);
      return requireScan(decodeDesktopAttempt<ObservedScanAttempt>(wire), acquisition);
    },
    brief: (name, reportId, findingId) => invoke("brief", { name, reportId, findingId }),
    drift: (a, b) => invoke("drift", { a, b }),
    indexAdvice: (name, reportId) => invoke("index_advice", { name, reportId }),
    dashboard: (name, windowMinutes, reportId) => invoke("dashboard", { name, windowMinutes, reportId }),
    verifyFindings: (target, reportId, ids, askedFor) => invoke("verify_findings", { target, reportId, ids, askedFor }),
    exportFinding: (name, reportId, findingId, format, options) => invoke("export_finding", { name, reportId, findingId, format, options }),
  };
}
