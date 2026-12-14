import type { HistoricalSourceOverhead as SourceHistory } from "../gen/HistoricalSourceOverhead";
import type { ObservedProbeAttempt as ProbeAttempt } from "../gen/ObservedProbeAttempt";
import type { ObservedScanAttempt as ScanAttempt } from "../gen/ObservedScanAttempt";
import type { ProviderAcquisitionReport as ProviderReport } from "../gen/ProviderAcquisitionReport";
import type { NativeSessionReadSummary } from "../gen/NativeSessionReadSummary";
import type { Report } from "../gen/Report";

/** Bind saved and live reads to the metrics and scan report returned by the desktop. */
export type HistoricalSourceOverhead = SourceHistory<NativeSessionReadSummary>;
export type ObservedProbeAttempt = ProbeAttempt<NativeSessionReadSummary>;
export type ObservedScanAttempt = ScanAttempt<Report, NativeSessionReadSummary>;
export type ProviderAcquisitionReport = ProviderReport<NativeSessionReadSummary>;
