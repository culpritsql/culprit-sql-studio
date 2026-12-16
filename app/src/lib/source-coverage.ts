import type { SourceOutcome } from "../gen/SourceOutcome";
import { t } from "./i18n";

/** A source as read: its name, how the read went (null when nothing was recorded) and why, when it fell short. */
export type ReadSource = { source: string; state: SourceOutcome["state"] | null; reason?: SourceOutcome["reason"] };

/** How a read fell short, in a few words; null when it was read in full. */
export function readQualification(state: ReadSource["state"]): string | null {
  switch (state) {
    case null: return t("ui.observation_list.source_unknown");
    case "partial": return t("ui.common.read_partial");
    case "unavailable": return t("ui.dashboard.status.unavailable");
    case "not-applicable": return t("ui.retained_failures.not_applicable");
    default: return null;
  }
}

/** Why a read fell short, as the source said; with `showUnknown`, says so when no reason was recorded. */
export function readReason(source: ReadSource, showUnknown = false): string | null {
  return source.reason?.text ?? (showUnknown ? t("ui.observation_list.source_unknown") : null);
}

/** The first source whose read fell short, for a panel's one coverage tag. */
export function firstShortfall(sources: ReadSource[]): ReadSource["state"] | undefined {
  return sources.map((source) => source.state).find((state) => readQualification(state) != null);
}
