import { NativeErrorDetail } from "../../components/NativeErrorDetail";
import { Check, Database, FolderOpen } from "lucide-react";
import { BusyLabel } from "../../components/ui/BusyLabel";
import { TestResult, type TestOutcome } from "../../components/ui/TestResult";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ConnectionSecurity } from "../../gen/ConnectionSecurity";
import type { Engine } from "../../gen/Engine";
import type { Environment } from "../../gen/Environment";
import { api, errorMessage, operationError, type ApiError } from "../../lib/api";
import { admitEngine, connectionSecurityFacts, connectFacts, engineFacts, ENGINES } from "../../lib/engines";
import { t, useLanguage } from "../../lib/i18n";
import { useResource } from "../../lib/use-resource";
import { LatestRequest } from "../../lib/requests";
import { openConnection, showCommittedSave } from "../../lib/store";
import { remember, rememberedChoice } from "../../lib/prefs";
import { SshFields } from "./SshFields";
import { sshConfig, type SshDraft } from "../../lib/ssh";
import { EnginePicker } from "./EnginePicker";

import { ConnectionSecurityFields } from "./ConnectionSecurityFields";
import { EnvironmentPicker } from "./EnvironmentPicker";
import "./new-connection-form.css";
import { displayedSecurity, sameSecurity, securityDraft } from "../../lib/connection-security";

type TestState = { status: "idle" } | { status: "busy"; operation: "test" | "save" } | { status: "ok"; label: string }
  | { status: "error"; error: ApiError; nativeDetail?: string; rawInputRefused?: boolean };

/** The engine picked last time, picked again on the next new connection. */
const ENGINE_KEY = "culprit.new.engine";
const PARSE_DELAY_MS = 150;

/** Stop a superseded paste before dispatch, including while the API is still loading. */
async function parseConnection(input: string, engine: Engine | null, viaSsh: boolean, signal: AbortSignal) {
  await new Promise<void>((resolve) => {
    const finish = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", finish);
      resolve();
    };
    const timer = setTimeout(finish, PARSE_DELAY_MS);
    signal.addEventListener("abort", finish, { once: true });
  });
  const result = await (await api(signal)).parseConnection(input, engine, viaSsh);
  if (result.engine) engineFacts(result.engine);
  return result;
}

/**
 * The engine first, then what it needs: a connection string for a server, the file for SQLite. The pick settles what
 * the text leaves open (a bare host, an ADO.NET string); a text that names another engine (a postgres:// URL, a .db
 * path) switches the pick and says so. Before anything is picked, a pasted connection string picks its own engine.
 */
export function NewConnectionForm({ onDone, canCancel }: { onDone: () => void; canCancel: boolean }) {
  const [engine, setEngine] = useState<Engine | null>(() => {
    const last = rememberedChoice<Engine | "">(ENGINE_KEY, "", ENGINES);
    return last || null;
  });
  const [switched, setSwitched] = useState(false);
  const [input, setInput] = useState("");
  const [chooseError, setChooseError] = useState<ApiError | null>(null);
  const [customName, setName] = useState<string | null>(null);
  const [customEnvironment, setEnvironment] = useState<Environment | null>(null);
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [security, setSecurity] = useState<ConnectionSecurity | null>(null);
  const securityMode = useRef<HTMLSelectElement>(null);
  const testAbort = useRef<AbortController | null>(null);
  const [ssh, setSsh] = useState<SshDraft | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const [test, setTest] = useState<TestState>({ status: "idle" });
  const [saving, setSaving] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const focusInput = useRef(false);
  const ids = useId();
  const facts = engine ? connectFacts(engine) : null;
  const viaSsh = ssh !== null && !!facts?.ssh;
  const action = useRef(new LatestRequest());
  const language = useLanguage();
  const key = useMemo(() => input.trim() ? { input, engine, viaSsh, language } : null,
    [input, engine, viaSsh, language]);
  const preview = useResource(key, ({ input, engine, viaSsh }, signal) => parseConnection(input, engine, viaSsh, signal));
  const parsed = preview.status === "ready" ? preview.value : null;
  const parseError = preview.status === "error" ? preview.error : chooseError;
  const name = customName ?? parsed?.suggested_name ?? "";
  const environment = customEnvironment ?? parsed?.environment ?? "development";

  useLayoutEffect(() => {
    action.current.invalidate();
    testAbort.current?.abort();
    setTest({ status: "idle" });
    return () => { action.current.invalidate(); testAbort.current?.abort(); };
  }, [input, engine, name, environment, user, password, ssh, security, parsed]);

  useEffect(() => {
    setSecurity(null);
    setChooseError(null);
  }, [input, engine]);

  // An explicit engine in the pasted text takes precedence. Parse again for that engine's defaults.
  useEffect(() => {
    if (!parsed?.engine || parsed.engine === engine) return;
    focusInput.current = true;
    setSwitched(engine !== null);
    setEngine(parsed.engine);
  }, [parsed, engine]);

  // The field has focus on opening; it gets it back after a pasted string switched the engine. Picking by hand keeps
  // focus in the picker for Tab.
  useEffect(() => {
    if (engine && focusInput.current) {
      field.current?.focus();
      focusInput.current = false;
    }
  }, [engine]);

  const pick = (next: Engine) => {
    if (next === engine || !admitEngine(next)) return;
    // A path and a connection string are different things: switching between a file and a server starts over.
    if (engine && connectFacts(engine).file !== connectFacts(next).file) setInput("");
    if (!connectFacts(next).ssh) setSsh(null);
    setEngine(next);
    setSwitched(false);
    setTest({ status: "idle" });
  };

  // Before an engine is picked, a pasted connection string picks its own.
  const onPaste = (e: React.ClipboardEvent) => {
    if (engine || e.target === field.current) return;
    const text = e.clipboardData.getData("text").trim();
    if (!text) return;
    e.preventDefault();
    setInput(text);
  };

  const onChoose = async () => {
    if (!engine) return;
    const current = action.current.start();
    setChooseError(null);
    try {
      const chosen = await (await api()).chooseDatabaseFile(engine);
      if (current() && chosen) setInput(chosen);
    } catch (err) {
      if (current()) setChooseError(errorMessage(err));
    }
  };

  // What was read is the picked engine's: the details and the buttons follow.
  const ready = !!parsed && !!engine && parsed.engine === engine;
  const securityFacts = engine ? connectionSecurityFacts(engine) : null;
  const defaultsCurrent = ready && (securityFacts !== null || facts?.file);
  const needsUser = ready && parsed.auth === "password" && !parsed.user;
  const needsPassword = ready && parsed.auth === "password" && !parsed.has_password;

  const parsedSecurity = securityDraft(parsed?.security, securityFacts);
  const resolvedSecurity = security ?? parsedSecurity;
  const securityChanged = security !== null && !sameSecurity(security, parsedSecurity);
  const rawInputRefused = test.status === "error" && test.rawInputRefused;

  const request = () => ({
    name,
    input,
    environment,
    engine,
    database: null,
    user: needsUser && user ? user : null,
    password: needsPassword && password ? password : null,
    password_env: null,
    ...(securityFacts && securityChanged && { security: displayedSecurity(securityFacts, parsed?.security, resolvedSecurity) }),
    auth: null,
    ssh: facts?.ssh ? sshConfig(ssh) ?? undefined : undefined,
  });

  const startTest = () => {
    const current = action.current.start();
    testAbort.current?.abort();
    const controller = new AbortController();
    testAbort.current = controller;
    return { current, signal: controller.signal };
  };

  const showConnectionError = (reason: unknown) => {
    const failure = operationError(reason);
    setTest({ status: "error", ...failure, rawInputRefused: !securityChanged && failure.error.code === "invalid_input" });
  };

  const submit = async (operation: "test" | "save") => {
    if (!defaultsCurrent || test.status === "busy" || !form.current?.reportValidity()) return;
    const { current, signal } = startTest();
    const candidate = request();
    setTest({ status: "busy", operation });
    try {
      const client = await api(signal);
      if (!current()) return;
      const server = await client.testConnection(candidate, signal, undefined, true);
      if (!current()) return;
      engineFacts(server.engine);
      if (operation === "test") {
        setTest({ status: "ok", label: `${server.product} · ${server.database}` });
        return;
      }
      setSaving(true);
      const saved = await client.addConnection(candidate);
      if (engine) remember(ENGINE_KEY, engine);
      showCommittedSave([saved], current() ? () => {
        onDone();
        void openConnection(saved.name);
      } : undefined);
    } catch (e) {
      if (current()) showConnectionError(e);
    } finally {
      if (operation === "save") setSaving(false);
      if (testAbort.current?.signal === signal) testAbort.current = null;
    }
  };

  return (
    <form
      ref={form}
      className="new-conn"
      onPaste={onPaste}
      onSubmit={(e) => {
        e.preventDefault();
        if (name) void submit("save");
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
                onChange={(event) => { setInput(event.target.value); setSwitched(false); setTest({ status: "idle" }); }} />
              {facts?.file && (
                <button type="button" className={`btn ${input.trim() ? "" : "primary"}`} onClick={onChoose}>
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
              onChange={(e) => setName(e.target.value)}
            />
            <span id={`${ids}-environment`} className="form-grid-label">{t("ui.new_connection_form.environment")}</span>
            <EnvironmentPicker value={environment} labelledBy={`${ids}-environment`} onChange={setEnvironment} />
            {needsUser && (
              <>
                <label htmlFor={`${ids}-user`}>{t("ui.new_connection_form.user")}</label>
                <input id={`${ids}-user`} value={user} spellCheck={false} autoComplete="off" onChange={(e) => setUser(e.target.value)} placeholder={t("ui.new_connection_form.user_placeholder")} />
              </>
            )}
            {needsPassword && (
              <>
                <label htmlFor={`${ids}-password`}>{t("ui.new_connection_form.password")}</label>
                <input id={`${ids}-password`} type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={t("ui.new_connection_form.password_placeholder")} />
              </>
            )}
            {!rawInputRefused && <div className="form-grid-wide">
              <ConnectionSecurityFields engine={engine} info={parsed.security} value={resolvedSecurity} source={security ? "custom" : parsed.security?.settings.mode ? "from_string" : "default"} modeRef={securityMode} onChange={setSecurity} onError={(error) => setTest({ status: "error", error })} />
            </div>}
            {facts?.ssh && <div className="form-grid-wide"><SshFields value={ssh} disabled={test.status === "busy"} onChange={(value) => {
              action.current.invalidate(); setSsh(value); setTest({ status: "idle" });
            }} /></div>}
            {environment === "production" && <p className="form-grid-wide new-conn-production">{t("ui.new_connection_form.production_notice")}</p>}
            <div className="form-grid-wide new-conn-actions">
              <button type="submit" className="btn primary" disabled={!name || !defaultsCurrent || test.status === "busy"}>
                <BusyLabel busy={test.status === "busy" && test.operation === "save"} label={t("ui.new_connection_form.connect")} busyLabel={t("ui.new_connection_form.connecting")} />
              </button>
              <button type="button" className="btn" disabled={!defaultsCurrent || test.status === "busy"} onClick={() => void submit("test")}>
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
