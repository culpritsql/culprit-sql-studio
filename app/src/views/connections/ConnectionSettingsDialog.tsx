import { NativeErrorDetail } from "../../components/NativeErrorDetail";
import { KeyRound, Settings2 } from "lucide-react";
import { useEffect, useId, useRef, useState, type MouseEvent } from "react";
import { BusyLabel } from "../../components/ui/BusyLabel";
import { Dialog } from "../../components/ui/Dialog";
import { TestResult, type TestOutcome } from "../../components/ui/TestResult";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { ConnectionSettings } from "../../gen/ConnectionSettings";
import { api, errorMessage, operationError, type ApiError } from "../../lib/api";
import { displayedSecurity, securityDraft, sameSecurity } from "../../lib/connection-security";
import { admitEngine, connectionSecurityFacts, connectFacts, engineFacts, serverName, UnsupportedEngineError } from "../../lib/engines";
import { isSavedConnectionRouteCurrent, savedConnectionRouteKey } from "../../lib/saved-connection-route";
import { t } from "../../lib/i18n";
import { LatestRequest } from "../../lib/requests";
import { showCommittedEdit, toast } from "../../lib/store";
import { ConnectionSecurityFields } from "./ConnectionSecurityFields";
import { EnvironmentPicker } from "./EnvironmentPicker";

/** Whether this connection has settings to edit here: its environment, and its TLS or file. */
export function hasConnectionSettings(connection: ConnectionInfo): boolean {
  const facts = admitEngine(connection.engine);
  return !!facts && (facts.connect.file || !!facts.connection_security);
}

/** "Edit connection" in words, where a failed scan offers it beside Try again. */
export function EditConnectionButton({ connection }: { connection: ConnectionInfo }) {
  const [open, setOpen] = useState(false);
  if (!hasConnectionSettings(connection)) return null;
  return <>
    <button type="button" className="btn" onClick={() => setOpen(true)}><Settings2 size={13} aria-hidden />{t("ui.connection_settings.title")}</button>
    {open && <ConnectionSettingsDialog connection={connection} onClose={() => setOpen(false)} />}
  </>;
}

type Status = { kind: "idle" } | { kind: "testing" | "saving" } | { kind: "ok"; server: string } | { kind: "error"; error: ApiError; nativeDetail?: string; unsupportedProbe?: boolean };

type ConnectionSettingsDraft = Required<ConnectionSettings>;

/**
 * The saved connection's environment and security, tested before they are saved. Focus returns where it was. A
 * connection replaced under the same name starts a fresh draft: its pending Test and edits belonged to the old one.
 */
export function ConnectionSettingsDialog({ connection, onClose }: { connection: ConnectionInfo; onClose: () => void }) {
  return <SettingsDialog key={savedConnectionRouteKey(connection)} connection={connection} onClose={onClose} />;
}

function SettingsDialog({ connection, onClose }: { connection: ConnectionInfo; onClose: () => void }) {
  const securityFacts = connectionSecurityFacts(connection.engine);
  const [initial] = useState<ConnectionSettingsDraft>(() => ({
    environment: connection.environment,
    security: securityDraft(connection.security, securityFacts),
  }));
  const [draft, setDraft] = useState(initial);
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const mode = useRef<HTMLSelectElement>(null);
  const action = useRef(new LatestRequest());
  const testAbort = useRef<AbortController | null>(null);
  const id = useId();
  const saving = status.kind === "saving";
  const testing = status.kind === "testing";
  const canSave = !saving && !testing && !(status.kind === "error" && status.unsupportedProbe);
  const start = () => {
    const owns = action.current.start();
    return () => owns() && isSavedConnectionRouteCurrent(connection);
  };
  const securityChanged = !sameSecurity(draft.security, initial.security);
  const changed = draft.environment !== initial.environment || securityChanged;
  const settingsPayload = (): ConnectionSettings => ({
    environment: draft.environment,
    ...(securityChanged && { security: displayedSecurity(securityFacts, connection.security, draft.security) }),
  });
  const file = connectFacts(connection.engine).file;
  useEffect(() => () => { action.current.invalidate(); testAbort.current?.abort(); }, []);
  const update = (changes: Partial<ConnectionSettingsDraft>) => {
    action.current.invalidate(); testAbort.current?.abort(); setDraft((current) => ({ ...current, ...changes })); setStatus({ kind: "idle" });
  };
  const test = async (event: MouseEvent<HTMLButtonElement>) => {
    if (!event.currentTarget.form?.reportValidity()) return;
    const owns = start();
    testAbort.current?.abort(); const controller = new AbortController(); testAbort.current = controller;
    setStatus({ kind: "testing" });
    try {
      const client = await api();
      if (!owns()) return;
      const server = await client.testConnectionSettings(connection.name, settingsPayload(), controller.signal, undefined, true);
      if (!owns()) return;
      engineFacts(server.engine);
      setStatus({ kind: "ok", server: `${server.product} · ${server.database}` });
    } catch (error) { if (owns()) {
      const failure = operationError(error);
      setStatus({ kind: "error", error: failure.error, nativeDetail: failure.nativeDetail, unsupportedProbe: error instanceof UnsupportedEngineError });
    } }
  };
  const save = async (form: HTMLFormElement) => {
    if (!canSave || !isSavedConnectionRouteCurrent(connection) || !form.reportValidity()) return;
    if (!changed) { onClose(); return; }
    const owns = start(); testAbort.current?.abort(); setStatus({ kind: "saving" });
    try {
      const client = await api();
      if (!owns()) return;
      const saved = await client.setConnectionSettings(connection.name, settingsPayload());
      showCommittedEdit(connection, saved, owns() ? () => {
        if (!saved.save_warning) toast(t("ui.connection_settings.saved", { name: connection.name }));
        onClose();
      } : undefined);
    } catch (error) { if (owns()) setStatus({ kind: "error", error: errorMessage(error) }); }
  };
  return (
    <Dialog title={t("ui.connection_settings.title")} subtitle={connection.name} closeDisabled={saving} onClose={onClose}
      onSubmit={(event) => void save(event.currentTarget)}
      headerExtra={changed && <span className="connection-settings-unsaved">{t("ui.connection_settings.unsaved")}</span>}
      footerStart={<button type="button" className="btn" disabled={saving || testing} onClick={(event) => void test(event)}>
        <BusyLabel busy={testing} label={t("ui.connection_settings.test")} busyLabel={t("ui.connection_settings.testing")} />
      </button>}
      footer={<>
        <button type="button" className="btn ghost" disabled={saving} onClick={onClose}>{t("ui.common.cancel")}</button>
        <button type="submit" className="btn primary" disabled={!canSave}>
          <BusyLabel busy={saving} label={t("ui.connection_settings.save")} busyLabel={t("ui.common.saving")} />
        </button>
      </>}>
      <dl className="connection-settings-endpoint"><div><dt>{t("ui.new_connection_form.engine")}</dt><dd>{serverName(connection.engine, connection.last_report?.product)}</dd></div>
        <div><dt>{file ? t("ui.new_connection_form.file") : t("ui.connection_settings.server")}</dt><dd className="mono">{file ? connection.database ?? connection.host : `${connection.host}${connection.port ? `:${connection.port}` : ""}`}</dd></div>
        {!file && connection.database && <div><dt>{t("ui.connection_settings.database")}</dt><dd className="mono">{connection.database}</dd></div>}
        {connection.user && <div><dt>{t("ui.connection_settings.user")}</dt><dd className="mono">{connection.user}</dd></div>}
      </dl>
      <div className="connection-settings-environment"><span id={`${id}-environment`}>{t("ui.new_connection_form.environment")}</span><EnvironmentPicker value={draft.environment} disabled={saving} labelledBy={`${id}-environment`} onChange={(environment) => update({ environment })} /></div>
      {connection.has_secret && <p className="connection-settings-credentials"><KeyRound size={13} aria-hidden />{t("ui.connection_settings.credentials_saved")}</p>}
      <ConnectionSecurityFields engine={connection.engine} info={connection.security} value={draft.security} source={securityChanged ? "custom" : "saved"} disabled={saving} modeRef={mode} onChange={(security) => update({ security })} onError={(error) => setStatus({ kind: "error", error })} />
      <div aria-live="polite"><TestResult outcome={outcome(status, () => mode.current?.focus())} /></div>
      <p className="connection-settings-scope">{t("ui.connection_settings.scope")}</p>
    </Dialog>
  );
}

/** The test's (or save's) outcome; a refused TLS setting offers to go to the TLS mode. */
function outcome(status: Status, configureTls: () => void): TestOutcome | null {
  if (status.kind === "ok") return { kind: "ok", message: t("ui.connection_settings.success", { server: status.server }) };
  if (status.kind !== "error") return null;
  return {
    kind: "error", message: status.error.message, hint: status.error.hint,
    detail: <NativeErrorDetail text={status.nativeDetail} />,
    action: status.error.detail === "connection-security" && <button type="button" className="btn small" onClick={configureTls}>{t("ui.connection_security.configure")}</button>,
  };
}
