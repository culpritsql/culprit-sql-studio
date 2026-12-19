import { NativeErrorDetail } from "../../components/NativeErrorDetail";
import { useEffect, useRef, useState, type MouseEvent } from "react";
import { BusyLabel } from "../../components/ui/BusyLabel";
import { Dialog } from "../../components/ui/Dialog";
import { TestResult, type TestOutcome } from "../../components/ui/TestResult";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import { sameSsh, sshConfig, sshDraft, type SshDraft } from "../../lib/ssh";
import { api, errorMessage, operationError, type ApiError } from "../../lib/api";
import { isSavedConnectionRouteCurrent, savedConnectionRouteKey } from "../../lib/saved-connection-route";
import { engineFacts, UnsupportedEngineError } from "../../lib/engines";
import { t } from "../../lib/i18n";
import { LatestRequest } from "../../lib/requests";
import { loadConnections, toast, recordSsh } from "../../lib/store";
import { SshFields } from "./SshFields";

type Status = { kind: "idle" } | { kind: "testing" | "saving" } | { kind: "ok"; label: string } | { kind: "error"; error: ApiError; nativeDetail?: string; unsupportedProbe?: boolean };

/** The saved connection's SSH jump host, tested before it is saved. Focus returns where it was. */
export function SshDialog({ connection, onClose }: { connection: ConnectionInfo; onClose: () => void }) {
  return <SshEditor key={savedConnectionRouteKey(connection)} connection={connection} onClose={onClose} />;
}

function SshEditor({ connection, onClose }: { connection: ConnectionInfo; onClose: () => void }) {
  const [draft, setDraft] = useState<SshDraft | null>(() => sshDraft(connection.ssh));
  const abort = useRef<AbortController | null>(null);
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const action = useRef(new LatestRequest());
  const saving = status.kind === "saving";
  const testing = status.kind === "testing";
  const canSave = !saving && !testing && !(status.kind === "error" && status.unsupportedProbe);
  const start = () => {
    const owns = action.current.start();
    return () => owns() && isSavedConnectionRouteCurrent(connection);
  };
  useEffect(() => () => { action.current.invalidate(); abort.current?.abort(); }, []);
  const test = async (event: MouseEvent<HTMLButtonElement>) => {
    if (!event.currentTarget.form?.reportValidity()) return;
    const current = start();
    abort.current?.abort();
    const controller = new AbortController();
    abort.current = controller;
    setStatus({ kind: "testing" });
    try {
      const client = await api();
      if (!current()) return;
      const server = await client.testSsh(connection, sshConfig(draft), controller.signal, undefined, true);
      if (!current()) return;
      engineFacts(server.engine);
      setStatus({ kind: "ok", label: `${server.product} · ${server.database}` });
    } catch (error) { if (current()) {
      const failure = operationError(error);
      setStatus({ kind: "error", error: failure.error, nativeDetail: failure.nativeDetail, unsupportedProbe: error instanceof UnsupportedEngineError });
    } }
  };
  const save = async (form: HTMLFormElement) => {
    if (!canSave || !isSavedConnectionRouteCurrent(connection) || !form.reportValidity()) return;
    const current = start();
    try {
      const candidate = sshConfig(draft);
      if (sameSsh(candidate, connection.ssh)) { onClose(); return; }
      setStatus({ kind: "saving" });
      const client = await api();
      if (!current()) return;
      const saved = await client.setSsh(connection, candidate);
      if (!current()) {
        // The original form retired. Reconcile the committed row without replaying a superseded save.
        void loadConnections().catch(() => {});
        return;
      }
      recordSsh(connection, saved);
      if (!saved.save_warning) toast(saved.ssh ? t("ui.ssh_setting.saved", { name: connection.name }) : t("ui.ssh_setting.disabled", { name: connection.name }));
      onClose();
    } catch (error) { if (current()) setStatus({ kind: "error", error: errorMessage(error) }); }
  };
  return (
    <Dialog title={t("ui.ssh_fields.jump_host")} subtitle={connection.name} closeDisabled={saving} onClose={onClose}
      closeLabel={t("ui.ssh_setting.close")}
      onSubmit={(event) => { if (!saving) void save(event.currentTarget); }}
      onKeyDown={(event) => { if ((event.metaKey || event.ctrlKey) && event.key === "Enter") event.preventDefault(); }}
      footerStart={<button type="button" className="btn" disabled={saving || testing} onClick={(event) => void test(event)}>
        <BusyLabel busy={testing} label={t("ui.ssh_setting.test")} busyLabel={t("ui.ssh_setting.testing")} />
      </button>}
      footer={<>
        <button type="button" className="btn ghost" disabled={saving} onClick={onClose}>{t("ui.common.cancel")}</button>
        <button type="submit" className="btn primary" disabled={!canSave}>
          <BusyLabel busy={saving} label={t("ui.ssh_setting.save")} busyLabel={t("ui.common.saving")} />
        </button>
      </>}>
      <div className="ssh-endpoint"><span>{t("ui.ssh_setting.database")}</span><span>{connection.display}</span></div>
      <SshFields value={draft} disabled={saving} onChange={(value) => {
        action.current.invalidate();
        abort.current?.abort();
        setDraft(value);
        setStatus({ kind: "idle" });
      }} />
      <div aria-live="polite"><TestResult outcome={sshOutcome(status)} /></div>
    </Dialog>
  );
}

function sshOutcome(status: Status): TestOutcome | null {
  if (status.kind === "ok") return { kind: "ok", message: t("ui.ssh_setting.connected", { server: status.label }) };
  if (status.kind !== "error") return null;
  return { kind: "error", message: status.error.message, hint: status.error.hint, detail: <NativeErrorDetail text={status.nativeDetail} /> };
}
