import { useState } from "react";
import type { ConnectionInfo } from "../../../gen/ConnectionInfo";
import { api, errorMessage, isDesktop } from "../../../lib/api";
import { t } from "../../../lib/i18n";
import { showCommittedEdit } from "../../../lib/store";
import { CardEditor } from "./CardEditor";

/** Pick the framework's query log in the system's file dialog; true when one was chosen. */
export async function chooseQueryLog(connection: ConnectionInfo): Promise<boolean> {
  const chosen = await (await api()).chooseQueryLog(connection.name);
  return !!chosen && showCommittedEdit(connection, chosen);
}

/**
 * The log the application's framework writes (Rails, Django, EF Core, Phoenix), which scans read the statements from
 * when the database keeps none. The desktop app picks the file in the system's dialog; the browser demo takes a path.
 */
export function QueryLogEditor({ connection: c, onDone }: { connection: ConnectionInfo; onDone: () => void }) {
  const [path, setPath] = useState(c.query_log ?? "");
  const [error, setError] = useState<string | null>(null);
  const label = t("ui.connection_card.query_log.add_label", { name: c.name });
  const save = async (value: string | null) => {
    try {
      const saved = await (await api()).setQueryLog(c.name, value);
      showCommittedEdit(c, saved, onDone);
    } catch (e) {
      setError(errorMessage(e).message);
    }
  };
  const choose = async () => {
    try {
      if (await chooseQueryLog(c)) onDone();
    } catch (e) {
      setError(errorMessage(e).message);
    }
  };
  if (isDesktop()) {
    return (
      <CardEditor label={label} error={error} onEscape={onDone}>
        <span className="muted mono" title={c.query_log ?? ""}>{c.query_log?.split(/[\\/]/).pop()}</span>
        <button type="button" className="btn small" autoFocus onClick={() => void choose()}>{t("ui.connection_card.query_log.choose_another")}</button>
        {c.query_log && <button type="button" className="btn small ghost" onClick={() => void save(null)}>{t("ui.common.remove")}</button>}
        <button type="button" className="btn small ghost" onClick={onDone}>{t("ui.common.done")}</button>
      </CardEditor>
    );
  }
  return (
    <CardEditor label={label} error={error} onEscape={onDone}>
      <input className="alias-input" autoFocus value={path} aria-label={label} placeholder="/path/to/log/production.log"
        onChange={(event) => setPath(event.target.value)}
        onKeyDown={(event) => { if (event.key === "Enter" && path.trim()) void save(path.trim()); }} />
      <button type="button" className="btn small" disabled={!path.trim()} onClick={() => void save(path.trim())}>{t("ui.common.save")}</button>
      {c.query_log && <button type="button" className="btn small ghost" onClick={() => void save(null)}>{t("ui.common.remove")}</button>}
      <button type="button" className="btn small ghost" onClick={onDone}>{t("ui.common.cancel")}</button>
    </CardEditor>
  );
}
