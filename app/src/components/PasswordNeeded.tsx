import { KeyRound } from "lucide-react";
import { useEffect, useState } from "react";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import { api, errorMessage } from "../lib/api";
import { t } from "../lib/i18n";
import { requestPasswordPrompt } from "../lib/password-prompt";
import { NativeErrorDetail } from "./NativeErrorDetail";
import { BusyLabel } from "./ui/BusyLabel";
import { StatePanel } from "./ui/StatePanel";
import "./password-needed.css";
import { prepareScan, showCommittedEdit } from "../lib/store";

/** The password inside a pasted connection URL (postgres://user:secret@host/db), or the text itself. */
function passwordFrom(input: string): string {
  const text = input.trim();
  if (text.includes("://")) {
    try {
      const url = new URL(text);
      if (url.password) return decodeURIComponent(url.password);
    } catch {}
  }
  const ado = text.match(/(?:^|;)\s*(?:password|pwd)\s*=\s*([^;]*)/i);
  return ado ? ado[1]!.trim() : text;
}

/**
 * Shown when a scan was refused for want of a password: ask for it right here, keep it in the OS keychain, scan again.
 * A pasted connection string works too; only its password is taken.
 */
export function PasswordNeeded({ connection, message, nativeDetail }: { connection: ConnectionInfo; message: string; nativeDetail?: string }) {
  const { name, preference_scope } = connection;
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [canPrompt, setCanPrompt] = useState(false);

  useEffect(() => {
    let active = true;
    setCanPrompt(false);
    setError(null);
    void (async () => {
      const result = await requestPasswordPrompt({ name, preference_scope }, await api());
      if (!active) return;
      if (result.ok) {
        setCanPrompt(true);
      } else {
        setError(result.error);
      }
    })();
    return () => {
      active = false;
    };
  }, [name, preference_scope]);

  const save = async () => {
    const password = passwordFrom(value);
    if (busy || !password) return;
    const scan = prepareScan(connection.name);
    setBusy(true);
    setError(null);
    try {
      const saved = await (await api()).setPassword(connection, password);
      setValue("");
      if (showCommittedEdit(connection, saved)) await scan();
    } catch (e) {
      setError(errorMessage(e).message);
    } finally {
      setBusy(false);
    }
  };

  const note = error ?? message;
  return (
    <StatePanel icon={<KeyRound size={18} />} title={t("ui.password_needed.title", { connection: connection.name })}
      actions={canPrompt && (
        <form className="password-needed-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
          <input type="password" autoFocus value={value} aria-label={t("ui.password_needed.placeholder")} placeholder={t("ui.password_needed.placeholder")}
            onChange={(e) => setValue(e.target.value)} autoComplete="off" spellCheck={false} />
          <button className="btn primary" type="submit" disabled={!value.trim() || busy}>
            <BusyLabel busy={busy} label={t("ui.password_needed.save_and_scan")} busyLabel={t("ui.password_needed.signing_in")} />
          </button>
        </form>
      )}
      details={!error && <NativeErrorDetail text={nativeDetail} />}>
      <p>
        {connection.user != null
          ? t("ui.password_needed.explain", { user: connection.user, host: connection.host })
          : t("ui.password_needed.explain_saved_user", { host: connection.host })}
      </p>
      {note && <p className={error ? "password-needed-error" : "password-needed-note"} role={error ? "alert" : undefined}>{note}</p>}
    </StatePanel>
  );
}
