import { useCallback, useEffect, useRef, useState } from "react";
import type { ProviderAcquisitionReport } from "../gen/ProviderAcquisitionReport";
import type { RecoveryLabel } from "../gen/RecoveryLabel";
import type { RecoveryTransport } from "../gen/RecoveryTransport";
import type { ScanRecoveryRoute } from "../gen/ScanRecoveryRoute";
import type { ScanRecoveryStatus } from "../gen/ScanRecoveryStatus";
import { api, type ApiError, errorMessage } from "../lib/api";
import { contextPreview } from "../lib/context-preview";
import { dateFormat } from "../lib/format";
import { t } from "../lib/i18n";
import { LatestRequest } from "../lib/requests";
import { loadConnections, prepareScan, scan, setState } from "../lib/store";
import { NativeErrorDetail } from "./NativeErrorDetail";
import { ProviderAcquisition } from "./ProviderAcquisition";

function collectionStop(error: ApiError) {
  const { detail } = error;
  return detail && typeof detail === "object" && "collection-stopped" in detail ? detail["collection-stopped"] : undefined;
}

export function scanNeedsVerification(error: ApiError) {
  return collectionStop(error) === "cancellation-unconfirmed";
}

const SUMMARY_CHARACTERS = 220;

export function scanFailureSummary(error: ApiError): string {
  return contextPreview((error.hint || error.message).replace(/\s+/gu, " ").trim(), SUMMARY_CHARACTERS).text;
}

export function ScanFailure({ name, error, acquisition, nativeDetail, recoveryRoute }: {
  name: string; error: ApiError; acquisition?: ProviderAcquisitionReport | null; nativeDetail?: string; recoveryRoute?: ScanRecoveryRoute;
}) {
  const paused = scanNeedsVerification(error);
  const stale = collectionStop(error) === "source-changed" || error.detail === "session-action-changed";
  const summary = stale ? t("ui.scan_recovery.route_changed") : scanFailureSummary(error);
  return (
    <section className="scan-failure">
      <h2>{paused ? t("ui.scan_recovery.paused") : t("ui.app.scan_failed", { name: recoveryRoute?.name ?? name })}</h2>
      {paused && recoveryRoute
        ? <ScanRecovery key={recoveryRoute.revision} name={name} target={recoveryRoute} />
        : <>
        <p className="selectable">{summary}</p>
        <NativeErrorDetail text={nativeDetail} />
        {stale ? <ReselectConnection /> : !paused && <button type="button" className="btn" onClick={() => scan(name, recoveryRoute)}>{t("ui.common.try_again")}</button>}
        {(error.message !== summary || (error.hint && error.hint !== summary)) && <details className="scan-error-details">
          <summary>{t("ui.scan_recovery.full_error")}</summary>
          <textarea readOnly rows={5} spellCheck={false} aria-label={t("ui.scan_recovery.full_error")}
            value={error.hint && error.hint !== summary && error.hint !== error.message ? `${error.message}\n\n${error.hint}` : error.message} />
        </details>}
      </>}
      {acquisition && <details><summary>{t("ui.scan_recovery.details")}</summary><ProviderAcquisition report={acquisition} /></details>}
    </section>
  );
}

function ReselectConnection() {
  function reselect() {
    setState({ active: null, view: "connections", report: { status: "none" } });
    void loadConnections().catch(() => {});
  }
  return <button type="button" className="btn" onClick={reselect}>{t("ui.scan_recovery.reselect")}</button>;
}

function ScanRecovery({ name, target }: { name: string; target: ScanRecoveryRoute }) {
  const owner = useRef(new LatestRequest()).current;
  const [recovery, setRecovery] = useState<ScanRecoveryStatus | null>(null);
  const [verified, setVerified] = useState(false);
  const [busy, setBusy] = useState(true);
  const [failure, setFailure] = useState<string | null>(null);
  const [needsReselect, setNeedsReselect] = useState(false);
  const inspect = useCallback(async () => {
    const current = owner.start();
    setBusy(true);
    setVerified(false);
    setFailure(null);
    setRecovery(null);
    try {
      const recovery = await (await api()).scanRecoveryStatus(target);
      if (current()) {
        setRecovery(recovery);
        if (!recovery.can_retry) setNeedsReselect(true);
      }
    } catch (error) {
      if (current()) setFailure(errorMessage(error).message);
    } finally {
      if (current()) setBusy(false);
    }
  }, [owner, target]);
  useEffect(() => {
    void inspect();
    return () => owner.invalidate();
  }, [inspect, owner]);

  const status = recovery?.record.status;
  const id = status?.observation_id;
  const original = recovery?.record.original_target;
  const currentTarget = recovery?.current_target;
  const currentName = currentTarget?.kind === "known" ? currentTarget.name : null;
  const routeChanged = currentTarget?.kind === "known" && (!currentTarget.matches_original || name !== target.name);
  const canRetry = !needsReselect && name === target.name && recovery?.can_retry === true && original != null;
  async function resume() {
    if (busy || !verified || !id || !original || !status?.source_quiescence_required) return;
    const scanAfterVerification = canRetry ? prepareScan(name, original.route) : null;
    const current = owner.start();
    setBusy(true);
    try {
      const client = await api();
      if (!current()) return;
      await client.acknowledgeScanQuiescence(original, id, true);
      if (!current()) return;
      const refreshed = await client.scanRecoveryStatus(target);
      if (!current()) return;
      setRecovery(refreshed);
      setVerified(false);
      if (!refreshed.can_retry) setNeedsReselect(true);
      if (scanAfterVerification && refreshed.can_retry && !refreshed.record.status.source_quiescence_required) {
        await scanAfterVerification();
      }
    } catch (error) {
      if (!current()) return;
      setFailure(errorMessage(error).message);
      setRecovery(null);
      setVerified(false);
    } finally {
      if (current()) setBusy(false);
    }
  }

  const route = status?.route;
  const time = recovery?.record.recorded_at_unix_seconds;
  return <>
    <p>{t("ui.scan_recovery.reason")}</p>
    {status?.source_quiescence_required && id && original && <>
      <dl className="selectable">
        <dt>{t("ui.scan_recovery.request")}</dt>
        <dd>{route?.kind === "saved-connection-test"
          ? t("ui.scan_recovery.saved_test", { name: original.route.name }) : original.route.name}</dd>
        <dt>{t("ui.scan_recovery.original_target")}</dt>
        <dd>{original.engine}{original.host !== null && <> · {recoveryLabel(original.host)}</>}
          {original.port !== null && <> · {t("ui.scan_recovery.port", { port: original.port })}</>}
          {original.database !== null && <> · {t("ui.scan_recovery.database", { name: recoveryLabel(original.database) })}</>}</dd>
        <RecoveryPath transport={original.transport} />
        {currentName && currentName !== original.route.name && <>
          <dt>{t("ui.scan_recovery.current_name")}</dt><dd>{currentName}</dd>
        </>}
        {time != null && <><dt>{t("ui.scan_recovery.recorded")}</dt><dd>{dateFormat({ dateStyle: "medium", timeStyle: "medium" }).format(time * 1000)}</dd></>}
        <dt>{t("ui.scan_recovery.observation")}</dt><dd><code>{id}</code></dd>
      </dl>
      <p>{t("ui.scan_recovery.verify")}</p>
      {original.transport.kind === "ssh" && <p>{t("ui.scan_recovery.verify_ssh")}</p>}
      <label><input type="checkbox" disabled={busy} checked={verified} onChange={(event) => setVerified(event.target.checked)} />{t("ui.scan_recovery.verified")}</label>
    </>}
    {routeChanged && <p>{t("ui.scan_recovery.route_changed")}</p>}
    {currentTarget?.kind === "unknown" && <p>{t("ui.scan_recovery.current_unknown")}</p>}
    {currentTarget?.kind === "absent" && <p>{t("ui.scan_recovery.current_absent")}</p>}
    {status && !status.source_quiescence_required && <p>{t("ui.scan_recovery.clear")}</p>}
    {failure && <p role="alert">{failure}</p>}
    <div className="actions">
      {status?.source_quiescence_required && id && original && <button type="button" className="btn primary" disabled={!verified || busy} onClick={() => void resume()}>{canRetry ? t("ui.scan_recovery.resume") : t("ui.scan_recovery.acknowledge")}</button>}
      {recovery && !canRetry && <ReselectConnection />}
      <button type="button" className="btn" disabled={busy} onClick={() => void inspect()}>{t("ui.scan_recovery.refresh")}</button>
    </div>
  </>;
}

function recoveryLabel(label: RecoveryLabel): string {
  return label.kind === "named" ? label.label : t("ui.scan_recovery.masked");
}

function sshRecoveryLabel(transport: Extract<RecoveryTransport, { kind: "ssh" }>): string {
  const values = { jump: recoveryLabel(transport.jump) };
  return transport.draft ? t("ui.scan_recovery.ssh_draft", values) : t("ui.scan_recovery.ssh_saved", values);
}

function RecoveryPath({ transport }: { transport: RecoveryTransport }) {
  if (transport.kind === "direct" && !transport.draft) return null;
  return <>
    <dt>{t("ui.scan_recovery.path")}</dt>
    <dd>{transport.kind === "direct"
      ? t("ui.scan_recovery.direct_draft")
      : <>
        {sshRecoveryLabel(transport)}
        {transport.port !== null && <> · {t("ui.scan_recovery.port", { port: transport.port })}</>}
      </>}</dd>
  </>;
}
