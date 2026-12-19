import { useState } from "react";
import type { ConnectionInfo } from "../../../gen/ConnectionInfo";
import { api, errorMessage } from "../../../lib/api";
import { t } from "../../../lib/i18n";
import { showCommittedEdit } from "../../../lib/store";
import { CardEditor } from "./CardEditor";

/** Discovered password-auth databases arrive without a secret; this stores one in the OS keychain. */
export function PasswordEditor({ connection, onDone }: { connection: ConnectionInfo; onDone: () => void }) {
  const { name } = connection;
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const save = async () => {
    if (saving || !password) return;
    setSaving(true);
    try {
      const saved = await (await api()).setPassword(connection, password);
      setPassword("");
      showCommittedEdit(connection, saved, onDone);
    } catch (e) {
      setError(errorMessage(e).message);
    } finally {
      setSaving(false);
    }
  };
  return (
    <CardEditor label={t("ui.connection_card.set_password_for", { name })} error={error} onEscape={() => { if (!saving) onDone(); }}>
      <input className="alias-input" type="password" autoFocus disabled={saving} value={password} aria-label={t("ui.connection_card.set_password_for", { name })}
        placeholder={t("ui.connection_card.password_placeholder")} onChange={(event) => setPassword(event.target.value)}
        onKeyDown={(event) => { if (event.key === "Enter") void save(); }} />
      <button type="button" className="btn small" disabled={saving || !password} onClick={() => void save()}>{t("ui.common.save")}</button>
      <button type="button" className="btn small ghost" disabled={saving} onClick={onDone}>{t("ui.common.cancel")}</button>
    </CardEditor>
  );
}
