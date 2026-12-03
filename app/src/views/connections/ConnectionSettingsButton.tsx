import { NativeErrorDetail } from "../../components/NativeErrorDetail";
import type { ProviderAcquisitionReport } from "../../gen/ProviderAcquisitionReport";
import { ProviderAcquisition } from "../../components/ProviderAcquisition";
import { Check, KeyRound, Settings2, X } from "lucide-react";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { ConnectionSettings } from "../../gen/ConnectionSettings";
import { api, errorMessage, operationError, type ApiError } from "../../lib/api";
import { displayedSecurity, securityDraft, sameSecurity } from "../../lib/connection-security";
import { admitEngine, connectionSecurityFacts, connectFacts, engineFacts, serverName, UnsupportedEngineError } from "../../lib/engines";
import { isSavedConnectionRouteCurrent, savedConnectionRouteKey } from "../../lib/saved-connection-route";
import { useFocusTrap } from "../../lib/focus";
import { t } from "../../lib/i18n";
import { LatestRequest } from "../../lib/requests";
import { loadConnections, toast } from "../../lib/store";
import { ConnectionSecurityFields } from "./ConnectionSecurityFields";
import { EnvironmentPicker } from "./EnvironmentPicker";

export function ConnectionSettingsButton({ connection }: { connection: ConnectionInfo }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const opened = useRef(false);
  useEffect(() => {
    if (open) opened.current = true;
    else if (opened.current) { opened.current = false; trigger.current?.focus(); }
  }, [open]);
  const facts = admitEngine(connection.engine);
  if (!facts || (!facts.connect.file && !facts.connection_security)) return null;
  return <>
    <button ref={trigger} type="button" className="btn ghost conn-settings" title={t("ui.connection_settings.edit_for", { name: connection.name })} aria-label={t("ui.connection_settings.edit_for", { name: connection.name })} onClick={() => setOpen(true)}><Settings2 size={13} /></button>
    {open && <ConnectionSettingsDialog key={savedConnectionRouteKey(connection)} connection={connection} onClose={() => setOpen(false)} />}
  </>;
}

type Status = { kind: "idle" } | { kind: "testing" | "saving" } | { kind: "ok"; server: string } | { kind: "error"; error: ApiError; nativeDetail?: string; unsupportedProbe?: boolean };

type ConnectionSettingsDraft = Required<ConnectionSettings>;

function ConnectionSettingsDialog({ connection, onClose }: { connection: ConnectionInfo; onClose: () => void }) {
  const securityFacts = connectionSecurityFacts(connection.engine);
  const [initial] = useState<ConnectionSettingsDraft>(() => ({
    environment: connection.environment,
    security: securityDraft(connection.security, securityFacts),
  }));
  const [draft, setDraft] = useState(initial);
  const [acquisition, setAcquisition] = useState<ProviderAcquisitionReport | null>(null);
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const form = useRef<HTMLFormElement>(null);
  const closeButton = useRef<HTMLButtonElement>(null);
  const mode = useRef<HTMLSelectElement>(null);
  const action = useRef(new LatestRequest());
  const testAbort = useRef<AbortController | null>(null);
  const id = useId();
  const saving = status.kind === "saving";
  const canSave = !saving && status.kind !== "testing" && !(status.kind === "error" && status.unsupportedProbe);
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
  useFocusTrap(form, true, () => { if (!saving) onClose(); });
  useLayoutEffect(() => { closeButton.current?.focus(); return () => { action.current.invalidate(); testAbort.current?.abort(); }; }, []);
  const update = (changes: Partial<ConnectionSettingsDraft>) => {
    action.current.invalidate(); testAbort.current?.abort(); setDraft((current) => ({ ...current, ...changes })); setAcquisition(null); setStatus({ kind: "idle" });
  };
  const test = async () => {
    if (!form.current?.reportValidity()) return;
    const owns = start();
    testAbort.current?.abort(); const controller = new AbortController(); testAbort.current = controller;
    setAcquisition(null);
    setStatus({ kind: "testing" });
    try {
      const client = await api();
      if (!owns()) return;
      const server = await client.testConnectionSettings(connection.name, settingsPayload(), controller.signal, (report) => {
        if (owns()) setAcquisition(report);
      }, true);
      if (!owns()) return;
      engineFacts(server.engine);
      setStatus({ kind: "ok", server: `${server.product} · ${server.database}` });
    } catch (error) { if (owns()) {
      const failure = operationError(error);
      setStatus({ kind: "error", error: failure.error, nativeDetail: failure.nativeDetail, unsupportedProbe: error instanceof UnsupportedEngineError });
    } }
  };
  const save = async () => {
    if (!canSave || !isSavedConnectionRouteCurrent(connection) || !form.current?.reportValidity()) return;
    if (!changed) { onClose(); return; }
    const owns = start(); testAbort.current?.abort(); setStatus({ kind: "saving" });
    try {
      const client = await api();
      if (!owns()) return;
      await client.setConnectionSettings(connection.name, settingsPayload());
      if (owns()) { toast(t("ui.connection_settings.saved", { name: connection.name })); onClose(); }
      await loadConnections();
    } catch (error) { if (owns()) setStatus({ kind: "error", error: errorMessage(error) }); }
  };
  return createPortal(<div className="connection-settings-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !saving) onClose(); }}>
    <form ref={form} className="connection-settings-dialog" tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} onSubmit={(event) => { event.preventDefault(); void save(); }} onKeyDown={(event) => {
      event.stopPropagation();
      if (event.key === "Escape") { event.preventDefault(); if (!saving) onClose(); }
    }}>
      <header className="connection-settings-header"><div><div className="connection-settings-title"><h2 id={`${id}-title`}>{t("ui.connection_settings.title")}</h2>{changed && <span className="connection-settings-unsaved">{t("ui.connection_settings.unsaved")}</span>}</div><p>{connection.name}</p></div>
        <button ref={closeButton} type="button" className="icon-btn" disabled={saving} aria-label={t("ui.common.cancel")} onClick={onClose}><X size={18} /></button>
      </header>
      <div className="connection-settings-content">
        <p className="connection-settings-intro">{t("ui.connection_settings.subtitle")}</p>
        <dl className="connection-settings-endpoint"><div><dt>{t("ui.new_connection_form.engine")}</dt><dd>{serverName(connection.engine, connection.last_report?.product)}</dd></div>
          <div><dt>{file ? t("ui.new_connection_form.file") : t("ui.connection_settings.server")}</dt><dd className="mono">{file ? connection.database ?? connection.host : `${connection.host}${connection.port ? `:${connection.port}` : ""}`}</dd></div>
          {!file && connection.database && <div><dt>{t("ui.connection_settings.database")}</dt><dd className="mono">{connection.database}</dd></div>}
          {connection.user && <div><dt>{t("ui.connection_settings.user")}</dt><dd className="mono">{connection.user}</dd></div>}
        </dl>
        <div className="connection-settings-environment"><span id={`${id}-environment`}>{t("ui.new_connection_form.environment")}</span><EnvironmentPicker value={draft.environment} disabled={saving} labelledBy={`${id}-environment`} onChange={(environment) => update({ environment })} /></div>
        {connection.has_secret && <p className="connection-settings-credentials"><KeyRound size={13} aria-hidden />{t("ui.connection_settings.credentials_saved")}</p>}
        <ConnectionSecurityFields engine={connection.engine} info={connection.security} value={draft.security} source={securityChanged ? "custom" : "saved"} disabled={saving} modeRef={mode} onChange={(security) => update({ security })} onError={(error) => setStatus({ kind: "error", error })} />
        <ProviderAcquisition report={acquisition} />
        <div aria-live="polite">
          {status.kind === "error" && <div className="notice error connection-settings-status" role="alert"><div><b>{status.error.message}</b>{status.error.hint && <div>{status.error.hint}</div>}<NativeErrorDetail text={status.nativeDetail} />{status.error.detail === "connection-security" && <button type="button" className="btn small" onClick={() => mode.current?.focus()}>{t("ui.connection_security.configure")}</button>}</div></div>}
          {status.kind === "ok" && <div className="connection-settings-success"><Check size={15} aria-hidden />{t("ui.connection_settings.success", { server: status.server })}</div>}
        </div>
        <p className="connection-settings-scope">{t("ui.connection_settings.scope")}</p>
      </div>
      <footer className="connection-settings-actions"><button type="button" className="btn" disabled={saving || status.kind === "testing"} onClick={() => void test()}>{status.kind === "testing" ? <><span className="spinner" />{t("ui.connection_settings.testing")}</> : t("ui.connection_settings.test")}</button><span className="connection-settings-spacer" /><button type="button" className="btn ghost" disabled={saving} onClick={onClose}>{t("ui.common.cancel")}</button><button type="submit" className="btn primary" disabled={!canSave}>{saving ? t("ui.common.saving") : t("ui.connection_settings.save")}</button></footer>
    </form>
  </div>, document.body);
}
