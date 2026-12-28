import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";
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

export interface ReportsApi {
  scanRecoveryStatus(route: ScanRecoveryRoute): Promise<ScanRecoveryStatus>;
  acknowledgeScanQuiescence(original: SavedAdmissionTarget, observationId: string, sourceQuiescent: true): Promise<void>;
  latestReport(target: SavedConnectionTarget, windowMinutes: number | null, population: NativeIdentity | null): Promise<Report | null>;
  reportAt(target: SavedConnectionTarget, reportId: string): Promise<Report>;
  scan(target: SavedConnectionTarget, windowMinutes: number | null, population: NativeIdentity | null, acquisition?: (report: ProviderAcquisitionReport) => void, askedFor?: boolean, recovery?: ScanRecovery): Promise<Report>;
  brief(target: SavedConnectionTarget, reportId: string, findingId: string): Promise<string>;
  /** What differs between the latest scans of two connections of the same engine. */
  drift(a: SavedConnectionTarget, b: SavedConnectionTarget): Promise<Drift>;
  /** The index advisor for the displayed report: indexes to add, to clean up, and tables to look at. */
  indexAdvice(target: SavedConnectionTarget, reportId: string): Promise<IndexAdvice>;
  /** The dashboard for the displayed report. The app polls live sessions separately. */
  dashboard(target: SavedConnectionTarget, reportId: string): Promise<[Dashboard, string | null]>;
  /** Re-scan and compare with the displayed exact report, finding by finding. */
  verifyFindings(target: SavedConnectionTarget, reportId: string, ids: string[], askedFor?: boolean): Promise<Verification>;
  exportFinding(target: SavedConnectionTarget, reportId: string, findingId: string, format: ExportFormat, options: ExportOptions): Promise<ExportFile>;
}

type ScanRecovery = { retry?: ScanRecoveryRoute; captured(route: ScanRecoveryRoute): void };

export function desktopReports(invoke: Invoke): ReportsApi {
  return {
    scanRecoveryStatus: (route) => invoke("scan_recovery_status", { route }),
    acknowledgeScanQuiescence: (original, observationId, sourceQuiescent) => invoke("acknowledge_scan_quiescence", { original, observationId, sourceQuiescent }),
    latestReport: (connection, windowMinutes, population) => invoke("latest_report", { target: savedConnectionTarget(connection), windowMinutes, population }),
    reportAt: (connection, reportId) => invoke("report_at", { target: savedConnectionTarget(connection), reportId }),
    scan: async (connection, windowMinutes, population, acquisition, askedFor, recovery) => {
      const { recovery_route: route, ...wire } = await invoke<ObservedScanAttempt & { recovery_route?: ScanRecoveryRoute }>(
        "scan", { target: savedConnectionTarget(connection), windowMinutes, population, askedFor, retry: recovery?.retry },
      );
      if (route) recovery?.captured(route);
      return requireScan(decodeDesktopAttempt<ObservedScanAttempt>(wire), acquisition);
    },
    brief: (connection, reportId, findingId) => invoke("brief", { target: savedConnectionTarget(connection), reportId, findingId }),
    drift: (a, b) => invoke("drift", { a: savedConnectionTarget(a), b: savedConnectionTarget(b) }),
    indexAdvice: (connection, reportId) => invoke("index_advice", { target: savedConnectionTarget(connection), reportId }),
    dashboard: (connection, reportId) => invoke("dashboard", { target: savedConnectionTarget(connection), reportId }),
    verifyFindings: (connection, reportId, ids, askedFor) => invoke("verify_findings", { target: savedConnectionTarget(connection), reportId, ids, askedFor }),
    exportFinding: (connection, reportId, findingId, format, options) =>
      invoke("export_finding", { target: savedConnectionTarget(connection), reportId, findingId, format, options }),
  };
}
