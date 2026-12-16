import type { ReactNode } from "react";
import type { SourceOutcome } from "../gen/SourceOutcome";
import { ObservationExplanationIssue, ObservationSourceIssue } from "./ObservationList";

/**
 * One source as one row: its evidence when it was read and explained; otherwise the read that failed; otherwise the
 * recorded evidence that couldn't be explained. Nothing when the source wasn't asked for.
 */
export function EvidenceOrIssue({ title, evidence, issue, unexplained }: {
  title: string;
  evidence?: ReactNode;
  issue?: SourceOutcome | readonly SourceOutcome[] | null;
  /** Why recorded evidence has no explanation; given only when something was recorded. */
  unexplained?: string | null;
}) {
  if (evidence != null && evidence !== false) return evidence;
  const failed: SourceOutcome[] = issue == null ? [] : Array.isArray(issue) ? [...issue] : [issue as SourceOutcome];
  if (failed.length > 0) return <ObservationSourceIssue sources={failed} title={title} />;
  return unexplained ? <ObservationExplanationIssue title={title} reason={unexplained} /> : null;
}
