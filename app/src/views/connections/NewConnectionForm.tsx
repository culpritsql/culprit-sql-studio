import { NativeErrorDetail } from "../../components/NativeErrorDetail";
import { Check, Database, FolderOpen } from "lucide-react";
import { BusyLabel } from "../../components/ui/BusyLabel";
import { TestResult, type TestOutcome } from "../../components/ui/TestResult";
import { useId, useRef } from "react";
import { t } from "../../lib/i18n";
import { useConnectionDraft } from "./use-connection-draft";
import { useConnectionSubmission, type TestState } from "./use-connection-submission";
import { SshFields } from "./SshFields";
import { EnginePicker } from "./EnginePicker";
import { ConnectionSecurityFields } from "./ConnectionSecurityFields";
import { EnvironmentPicker } from "./EnvironmentPicker";
import "./new-connection-form.css";

/**
 * The engine first, then what it needs: a connection string for a server, the file for SQLite. The pick settles what
 * the text leaves open (a bare host, an ADO.NET string); a text that names another engine (a postgres:// URL, a .db
 * path) switches the pick and says so. Before anything is picked, a pasted connection string picks its own engine.
 */
export function NewConnectionForm({ onDone, canCancel }: { onDone: () => void; canCancel: boolean }) {
  const { draft, connection, parseError, switched, field, file, pick, setInput, update, setUser, setSsh } = useConnectionDraft();
  const { engine, input, ssh, user, password, security } = draft;
  const { parsed, facts, name, environment, needsUser, needsPassword, resolvedSecurity } = connection;
  const { test, saving, submit, showError } = useConnectionSubmission(connection, onDone);
  const securityMode = useRef<HTMLSelectElement>(null);
  const form = useRef<HTMLFormElement>(null);
  const ids = useId();
  const ready = !!parsed && !!engine;
  const rawInputRefused = test.status === "error" && test.rawInputRefused;
  const canSubmit = connection.defaultsCurrent && !file.choosing && test.status !== "busy" && !saving;

  // Before an engine is picked, a pasted connection string picks its own.
  const onPaste = (e: React.ClipboardEvent) => {
    if (engine || e.target === field.current) return;
    const text = e.clipboardData.getData("text").trim();
    if (!text) return;
    e.preventDefault();
    setInput(text);
  };

  return (
    <form
      ref={form}
      className="new-conn"
      onPaste={onPaste}
      onSubmit={(e) => {
        e.preventDefault();
        if (canSubmit && name) void submit("save");
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && canCancel && !saving) onDone();
      }}
    >
      <fieldset className="new-conn-fields" disabled={saving}>
        <h2 className="new-conn-title">{t("ui.connections.new")}</h2>
        <div className="new-conn-connect">
          <div className="new-conn-field">
            <label htmlFor={`${ids}-engine`}>{t("ui.new_connection_form.engine")}</label>
            <EnginePicker id={`${ids}-engine`} value={engine} onChange={pick} />
          </div>
          <div className="new-conn-field">
            <label htmlFor={`${ids}-input`}>{facts?.file ? t("ui.new_connection_form.file") : t("ui.new_connection_form.connection_string")}</label>
            <div className="smart-input">
              <Database size={16} color="var(--text-3)" aria-hidden />
              <input ref={field} id={`${ids}-input`} value={input} spellCheck={false} autoFocus
                autoComplete="off" autoCapitalize="off" placeholder={facts?.example ?? t("ui.new_connection_form.paste")}
                aria-describedby={`${ids}-help`}
                onChange={(event) => setInput(event.target.value)} />
              {facts?.file && (
                <button type="button" className={`btn ${input.trim() ? "" : "primary"}`} onClick={file.choose} disabled={file.choosing || test.status === "busy"}>
                  <FolderOpen size={13} /> {t("ui.new_connection_form.choose_file")}
                </button>
              )}
            </div>
          </div>
        </div>
        <p id={`${ids}-help`} className={`new-conn-help ${parseError ? "error" : ""}`} role={parseError ? "alert" : undefined}>
          {parseError ? <>{parseError.message}{parseError.hint && <><br />{parseError.hint}</>}</> : ready && !facts?.file ? (
            <>
              <Check size={12} className="read" aria-hidden />
              {switched && <b>{t("ui.new_connection_form.switched", { engine: facts?.choice ?? "" })} </b>}
              <span className="mono">{parsed.display}</span>
              {parsed.auth === "entra" && ` · ${t("ui.new_connection_form.entra")}`}
              {parsed.options_not_imported && parsed.options_not_imported.length > 0 && (
                <> · {t("ui.import_panel.options_not_imported")}: {parsed.options_not_imported.join(", ")}</>
              )}
            </>
          ) : (
            <>
              {switched && <b>{t("ui.new_connection_form.switched", { engine: facts?.choice ?? "" })} </b>}
              {facts ? t(facts.accepts) : t("ui.new_connection_form.accepts")}
            </>
          )}
        </p>

        {ready && (
          <div className="form-grid">
            <label htmlFor={`${ids}-name`}>{t("ui.new_connection_form.name")}</label>
            <input
              id={`${ids}-name`}
              value={name}
              spellCheck={false}
              onChange={(e) => update({ name: e.target.value })}
            />
            <span id={`${ids}-environment`} className="form-grid-label">{t("ui.new_connection_form.environment")}</span>
            <EnvironmentPicker value={environment} labelledBy={`${ids}-environment`} onChange={(environment) => update({ environment })} />
            {needsUser && (
              <>
                <label htmlFor={`${ids}-user`}>{t("ui.new_connection_form.user")}</label>
                <input id={`${ids}-user`} value={user} spellCheck={false} autoComplete="off" onChange={(e) => setUser(e.target.value)} placeholder={t("ui.new_connection_form.user_placeholder")} />
              </>
            )}
            {needsPassword && (
              <>
                <label htmlFor={`${ids}-password`}>{t("ui.new_connection_form.password")}</label>
                <input id={`${ids}-password`} type="password" value={password} onChange={(e) => update({ password: e.target.value })} placeholder={t("ui.new_connection_form.password_placeholder")} />
              </>
            )}
            {!rawInputRefused && <div className="form-grid-wide">
              <ConnectionSecurityFields
                engine={engine} info={parsed.security} value={resolvedSecurity}
                source={security ? "custom" : parsed.security?.settings.mode ? "from_string" : "default"}
                modeRef={securityMode} onChange={(security) => update({ security })} onError={showError}
              />
            </div>}
            {facts?.ssh && <div className="form-grid-wide"><SshFields value={ssh} disabled={test.status === "busy"} onChange={setSsh} /></div>}
            {environment === "production" && <p className="form-grid-wide new-conn-production">{t("ui.new_connection_form.production_notice")}</p>}
            <div className="form-grid-wide new-conn-actions">
              <button type="submit" className="btn primary" disabled={!name || !canSubmit}>
                <BusyLabel busy={test.status === "busy" && test.operation === "save"} label={t("ui.new_connection_form.connect")} busyLabel={t("ui.new_connection_form.connecting")} />
              </button>
              <button type="button" className="btn" disabled={!canSubmit} onClick={() => { if (form.current?.reportValidity()) void submit("test"); }}>
                <BusyLabel busy={test.status === "busy" && test.operation === "test"} label={t("ui.new_connection_form.test")} busyLabel={t("ui.new_connection_form.testing")} />
              </button>
              {canCancel && (
                <button type="button" className="btn ghost" onClick={onDone}>
                  {t("ui.common.cancel")}
                </button>
              )}
            </div>
            <div className="form-grid-wide" aria-live="polite">
              <TestResult outcome={testOutcome(test, !rawInputRefused, () => securityMode.current?.focus())} />
            </div>
          </div>
        )}
      </fieldset>
    </form>
  );
}

/** What a test or a failed save left to say, in the one shape every connection form shows. */
function testOutcome(test: TestState, canConfigureSecurity: boolean, configureSecurity: () => void): TestOutcome | null {
  if (test.status === "ok") return { kind: "ok", message: test.label };
  if (test.status !== "error") return null;
  return {
    kind: "error",
    message: test.error.message,
    hint: test.error.hint,
    detail: <NativeErrorDetail text={test.nativeDetail} />,
    action: canConfigureSecurity && test.error.detail === "connection-security"
      ? <button type="button" className="btn small" onClick={configureSecurity}>{t("ui.connection_security.configure")}</button>
      : undefined,
  };
}
