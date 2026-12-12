import { sectionBody } from "./report-sections";
import type { ObservedProbeAttempt } from "../gen/ObservedProbeAttempt";
import type { ObservedScanAttempt } from "../gen/ObservedScanAttempt";
import type { ProviderAcquisitionReport } from "../gen/ProviderAcquisitionReport";
import { desktopRejection } from "./api";

/** The desktop can add a sentence to a failed reply, beside the original attempt shape. */
export type DesktopAttempt<T> = { attempt: T; nativeDetail?: string };

/** The raw Tauri reply is flat. Separate the detail before exposing the attempt to the app. */
export function decodeDesktopAttempt<T>(wire: unknown): DesktopAttempt<T> {
  const { native_detail, ...attempt } = wire as Record<string, unknown>;
  return { attempt: attempt as T, nativeDetail: typeof native_detail === "string" ? native_detail : undefined };
}

type AcquisitionListener = (report: ProviderAcquisitionReport) => void;
/** Each caller owns this attempt; neither errors nor a global last-result slot are mutated. */
export function requireProbe({ attempt, nativeDetail }: DesktopAttempt<ObservedProbeAttempt>, observe?: AcquisitionListener) {
  observe?.(attempt.acquisition);
  const outcome = attempt.outcome;
  switch (outcome.kind) {
    case "connected":
      return outcome.server;
    case "failed":
    case "finalization-failed":
    case "native-work-unconfirmed":
      throw desktopRejection(outcome.error, nativeDetail);
  }
}
export function requireScan({ attempt, nativeDetail }: DesktopAttempt<ObservedScanAttempt>, observe?: AcquisitionListener) {
  switch (attempt.kind) {
    case "complete": {
      const acquisition = sectionBody(attempt.report, "shared", "provider-acquisition");
      if (acquisition) observe?.(acquisition);
      return attempt.report;
    }
    case "failed":
    case "finalization-failed":
      observe?.(attempt.acquisition);
      throw desktopRejection(attempt.error, nativeDetail);
    case "native-work-unconfirmed":
      observe?.(attempt.acquisition);
      throw desktopRejection(attempt.error, nativeDetail);
  }
}
