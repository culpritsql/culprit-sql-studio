import { useState } from "react";
import { errorMessage } from "../../../lib/api";
import { t } from "../../../lib/i18n";
import { removeConnection } from "../../../lib/store";
import { BusyLabel } from "../../../components/ui/BusyLabel";
import { CardEditor } from "./CardEditor";

/** Forget the connection after confirming: its metadata and keychain password go; saved reports stay. */
export function RemoveConfirm({ name, onDone }: { name: string; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const remove = async () => {
    setBusy(true);
    try {
      await removeConnection(name);
    } catch (e) {
      setError(errorMessage(e).message);
      setBusy(false);
    }
  };
  return (
    <CardEditor label={t("ui.connection_card.remove", { name })} error={error} onEscape={() => { if (!busy) onDone(); }}>
      <span className="muted">{t("ui.connection_card.remove_confirm", { name })}</span>
      <button type="button" className="btn small danger" autoFocus disabled={busy} aria-busy={busy} onClick={() => void remove()}>
        <BusyLabel busy={busy} label={t("ui.common.remove")} busyLabel={t("ui.connection_card.removing")} />
      </button>
      <button type="button" className="btn small ghost" disabled={busy} onClick={onDone}>{t("ui.common.cancel")}</button>
    </CardEditor>
  );
}
