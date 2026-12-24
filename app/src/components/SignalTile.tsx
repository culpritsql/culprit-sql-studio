import type { Signal } from "../gen/Signal";
import { t } from "../lib/i18n";
import { SIGNAL_SCOPE, signalValue } from "../lib/waits";

/** Show the measurement with its scope and a plain-language description of a healthy value. */
export function SignalTile({ signal }: { signal: Signal }) {
  return (
    <div className={`signal-tile ${signal.status}`}>
      <div className="signal-head">
        <span className="signal-label" title={signal.label}>{signal.label}</span>
        {signal.status !== "info" && <i className={`sig-dot ${signal.status}`} title={signal.status === "good" ? t("ui.health.status.good") : signal.status === "watch" ? t("ui.health.status.watch") : t("ui.health.status.bad")} />}
      </div>
      <div className="signal-value">{signalValue(signal)}</div>
      <div className="signal-meta">
        <span className="scope">{SIGNAL_SCOPE[signal.scope]}</span>
        {signal.healthy && <span className="healthy" title={signal.healthy.text}>{signal.healthy.text}</span>}
      </div>
    </div>
  );
}
