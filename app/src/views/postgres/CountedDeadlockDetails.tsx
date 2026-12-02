import type { DeadlockReport } from "../../gen/DeadlockReport";
import { t } from "../../lib/i18n";
import { slot, withElements } from "../../lib/message-parts";

export function CountedDeadlockDetails({ report }: { report: DeadlockReport }) {
  return <>
    <p>
      {withElements(t("ui.deadlocks.postgres_counter", { from: slot(0), to: slot(1) }), [
        <code key="from">deadlock detected</code>,
        <code key="to">STATEMENT</code>,
      ])}
    </p>
    {report.lock_waits_logged === false && (
      <p className="muted">{t("ui.deadlocks.log_lock_waits_tip")}</p>
    )}
  </>;
}
