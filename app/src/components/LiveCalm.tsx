import { Lock } from "lucide-react";
import type { LiveState } from "../gen/LiveState";
import { t } from "../lib/i18n";

/** Live's line when it shows no blocking chain. Only a finished read can say that nobody waits. */
export function LiveCalm({ state, active, stopped }: { state: LiveState | null; active: number; stopped: boolean }) {
  if (!state) {
    return (
      <div className="live-calm">
        <span className="sev unknown" aria-hidden /> {stopped ? t("ui.live.not_read_yet") : t("ui.live.reading")}
      </div>
    );
  }
  // Without chains, an incomplete read either saw someone wait for a lock nobody was named for, or couldn't look.
  const incomplete = state.blocking_incomplete;
  const seenWaiting = incomplete && state.sessions.some((session) => session.waiting_on_lock);
  return (
    <div className={`live-calm ${incomplete ? "" : "good"}`}>
      <span className={seenWaiting ? "sev medium" : incomplete ? "sev unknown" : "pulse"} aria-hidden />{" "}
      {seenWaiting ? t("ui.live.lock_waits") : incomplete ? t("ui.live.limited") : t("ui.live.no_blocking")}
      {/* A login that sees only its own sessions can't say how many are active. */}
      {!state.unseen_sessions && ` · ${t("ui.live.active_sessions", { n: active, count: String(active) })}`}
      {state.session_actions_note && (
        <span className="muted live-note" title={t("ui.live.actions_note")}>
          <Lock size={12} /> {state.session_actions_note}
        </span>
      )}
    </div>
  );
}
