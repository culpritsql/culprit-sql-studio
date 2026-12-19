import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ConnectionSecurity } from "../../gen/ConnectionSecurity";
import type { Engine } from "../../gen/Engine";
import type { Environment } from "../../gen/Environment";
import type { NewConnection } from "../../gen/NewConnection";
import type { ParsedConnection } from "../../gen/ParsedConnection";
import { api, errorMessage, type ApiError } from "../../lib/api";
import { displayedSecurity, sameSecurity, securityDraft } from "../../lib/connection-security";
import { admitEngine, connectionSecurityFacts, connectFacts, engineFacts, ENGINES } from "../../lib/engines";
import { useLanguage } from "../../lib/i18n";
import { remember, rememberedChoice } from "../../lib/prefs";
import { abortableDelay, LatestRequest } from "../../lib/requests";
import { sshConfig, type SshDraft } from "../../lib/ssh";
import { useResource } from "../../lib/use-resource";

const ENGINE_KEY = "culprit.new.engine";
const PARSE_DELAY_MS = 150;

export function rememberEngine(engine: Engine) {
  remember(ENGINE_KEY, engine);
}

type Draft = {
  engine: Engine | null;
  input: string;
  name: string | null;
  environment: Environment | null;
  user: string;
  password: string;
  ssh: SshDraft | null;
  security: ConnectionSecurity | null;
};

function emptyDraft(): Draft {
  return {
    engine: rememberedChoice<Engine | "">(ENGINE_KEY, "", ENGINES) || null,
    input: "", name: null, environment: null, user: "", password: "", security: null, ssh: null,
  };
}

/** A different source owns its own supplemental login and TLS settings. Display choices belong to the form. */
function changeSource(draft: Draft, engine: Engine | null, input: string): Draft {
  if (engine === draft.engine && input === draft.input) return draft;
  const ssh = engine && connectFacts(engine).ssh ? draft.ssh : null;
  return { ...draft, engine, input, ssh, user: "", password: "", security: null };
}

function usePreview({ input, engine, ssh }: Draft) {
  const language = useLanguage();
  const viaSsh = ssh !== null;
  const key = useMemo(() => input.trim() ? { input, engine, viaSsh, language } : null,
    [input, engine, viaSsh, language]);
  return useResource(key, async ({ input, engine, viaSsh }, signal) => {
    await abortableDelay(PARSE_DELAY_MS, signal);
    const client = await api(signal);
    signal.throwIfAborted();
    const result = await client.parseConnection(input, engine, viaSsh);
    if (result.engine) engineFacts(result.engine);
    return result;
  });
}

/** Resolve one immutable preview for both the displayed fields and the command sent after validation. */
function resolveConnection(draft: Draft, parsed: ParsedConnection | null) {
  const { engine, input, ssh, user, password, security } = draft;
  const facts = engine ? connectFacts(engine) : null;
  const securityFacts = engine ? connectionSecurityFacts(engine) : null;
  const ready = !!parsed && !!engine && parsed.engine === engine;
  const defaultsCurrent = ready && (securityFacts !== null || !!facts?.file);
  const name = draft.name ?? parsed?.suggested_name ?? "";
  const environment = draft.environment ?? parsed?.environment ?? "development";
  const needsUser = ready && parsed.auth === "password" && !parsed.user;
  const needsPassword = ready && parsed.auth === "password" && !parsed.has_password;
  const parsedSecurity = securityDraft(parsed?.security, securityFacts);
  const resolvedSecurity = security ?? parsedSecurity;
  const securityChanged = security !== null && !sameSecurity(security, parsedSecurity);

  const request = (): NewConnection => ({
    name, input, environment, engine, database: null,
    user: needsUser && user ? user : null,
    password: needsPassword && password ? password : null,
    password_env: null, auth: null,
    ...(securityFacts && securityChanged && { security: displayedSecurity(securityFacts, parsed?.security, resolvedSecurity) }),
    ssh: facts?.ssh ? sshConfig(ssh) ?? undefined : undefined,
  });

  return {
    engine, facts, parsed: ready ? parsed : null, defaultsCurrent, name, environment,
    needsUser, needsPassword, resolvedSecurity, securityChanged, request,
  };
}

export type ResolvedConnection = ReturnType<typeof resolveConnection>;

/** A slow native picker can no longer replace a path typed while the dialog was open. */
function useFilePicker(engine: Engine | null, input: string, setInput: (next: string) => void) {
  const action = useRef(new LatestRequest());
  const [error, setError] = useState<ApiError | null>(null);
  const [choosing, setChoosing] = useState(false);
  useLayoutEffect(() => {
    setError(null);
    setChoosing(false);
    return () => action.current.invalidate();
  }, [engine, input]);

  const choose = async () => {
    if (!engine || choosing) return;
    const current = action.current.start();
    setError(null);
    setChoosing(true);
    try {
      const client = await api();
      if (!current()) return;
      const chosen = await client.chooseDatabaseFile(engine);
      if (current() && chosen) setInput(chosen);
    } catch (reason) {
      if (current()) setError(errorMessage(reason));
    } finally {
      if (current()) setChoosing(false);
    }
  };
  return { choose, choosing, error };
}

export function useConnectionDraft() {
  const [draft, setDraft] = useState(emptyDraft);
  const { engine, input } = draft;
  const [switched, setSwitched] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const refocus = useRef(false);
  const preview = usePreview(draft);
  const parsed = preview.status === "ready" ? preview.value : null;
  const connection = useMemo(() => resolveConnection(draft, parsed), [draft, parsed]);

  // A pasted engine takes precedence. Parse again for its defaults and restore focus after the switch.
  useEffect(() => {
    const next = parsed?.engine;
    if (!next || next === engine) return;
    refocus.current = true;
    setSwitched(engine !== null);
    setDraft((current) => changeSource(current, next, current.input));
  }, [parsed, engine]);
  useEffect(() => {
    if (engine && refocus.current) {
      field.current?.focus();
      refocus.current = false;
    }
  }, [engine]);

  const pick = (next: Engine) => {
    if (next === engine || !admitEngine(next)) return;
    const reset = engine && connectFacts(engine).file !== connectFacts(next).file;
    setDraft((current) => changeSource(current, next, reset ? "" : current.input));
    setSwitched(false);
  };
  const setInput = (next: string) => {
    setDraft((current) => changeSource(current, current.engine, next));
    setSwitched(false);
  };
  const file = useFilePicker(engine, input, setInput);
  const parseError = preview.status === "error" ? preview.error : file.error;
  const update = (changes: Partial<Pick<Draft, "name" | "environment" | "password" | "security">>) =>
    setDraft((current) => ({ ...current, ...changes }));
  const setUser = (user: string) => setDraft((current) => ({ ...current, user, password: "" }));
  const setSsh = (ssh: SshDraft | null) => setDraft((current) => ({ ...current, ssh, password: "" }));

  return { draft, connection, parseError, switched, field, file, pick, setInput, update, setUser, setSsh };
}
