import type { ConnectionInfo } from "../../../gen/ConnectionInfo";
import { useRef, useState } from "react";
import { errorMessage } from "../../../lib/api";
import { t } from "../../../lib/i18n";
import { renameConnection } from "../../../lib/store";
import { CardEditor } from "./CardEditor";

/** The connection's name, edited in place: Enter or leaving the field saves, Escape keeps the old one. */
export function RenameEditor({ connection, onDone }: { connection: ConnectionInfo; onDone: () => void }) {
  const { name } = connection;
  const [alias, setAlias] = useState(name);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const submitted = useRef(false);
  const save = async () => {
    if (submitted.current) return;
    submitted.current = true;
    if (alias === name) return onDone();
    setSaving(true);
    try {
      await renameConnection(connection, alias);
      onDone();
    } catch (e) {
      submitted.current = false;
      setError(errorMessage(e).message);
    } finally {
      setSaving(false);
    }
  };
  const cancel = () => {
    if (submitted.current) return;
    submitted.current = true;
    onDone();
  };
  return (
    <CardEditor label={t("ui.connection_card.rename", { name })} error={error} onEscape={cancel}>
      <input className="alias-input" autoFocus value={alias} readOnly={saving} aria-label={t("ui.connection_card.rename", { name })}
        aria-busy={saving} onChange={(event) => setAlias(event.target.value)} onBlur={() => void save()}
        onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); void save(); } }} />
      <span className="muted">{saving ? t("ui.common.saving") : t("ui.connection_card.rename_keys")}</span>
    </CardEditor>
  );
}
