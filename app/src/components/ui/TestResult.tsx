import { Check } from "lucide-react";
import type { ReactNode } from "react";
import "./test-result.css";

/** What a check said: it worked (one line), or it failed (the message, a hint, further detail, an action). */
export type TestOutcome =
  | { kind: "ok"; message: string }
  | { kind: "error"; message: string; hint?: string | null; detail?: ReactNode; action?: ReactNode };

/**
 * A connection test's outcome, the same way in every form: a green line with a check when it connected, an error box
 * when it didn't. Nothing while idle or busy; the busy state is the Test button's own `BusyLabel`.
 */
export function TestResult({ outcome }: { outcome: TestOutcome | null }) {
  if (!outcome) return null;
  if (outcome.kind === "ok") {
    return (
      <div className="test-result test-result-ok" role="status">
        <Check size={14} aria-hidden />
        <span>{outcome.message}</span>
      </div>
    );
  }
  return (
    <div className="test-result test-result-error" role="alert">
      <b>{outcome.message}</b>
      {outcome.hint && <div className="test-result-hint">{outcome.hint}</div>}
      {outcome.detail}
      {outcome.action && <div className="test-result-action">{outcome.action}</div>}
    </div>
  );
}
