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
  // Someone waits for a lock, and the read couldn't say who holds it: not the same as nobody waiting.
  const unnamedBlocker = state.sessions.some((session) => session.waiting_on_lock);
  return (
    <div className={`live-calm ${unnamedBlocker ? "" : "good"}`}>
      <span className={unnamedBlocker ? "sev medium" : "pulse"} aria-hidden />{" "}
      {unnamedBlocker ? t("ui.live.lock_waits") : state.notes.length > 0 ? t("ui.live.limited") : t("ui.live.no_blocking")}
      {` · ${t("ui.live.active_sessions", { n: active, count: String(active) })}`}
      {state.session_actions_note && (
        <span className="muted live-note" title={t("ui.live.actions_note")}>
          <Lock size={12} /> {state.session_actions_note}
        </span>
      )}
    </div>
  );
}
