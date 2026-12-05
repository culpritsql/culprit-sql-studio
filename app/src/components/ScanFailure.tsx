import { useCallback, useEffect, useRef, useState } from "react";
import type { ProviderAcquisitionReport } from "../gen/ProviderAcquisitionReport";
import type { ScanRecoveryRoute } from "../gen/ScanRecoveryRoute";
import type { ScanRecoveryStatus } from "../gen/ScanRecoveryStatus";
import { api, type ApiError, errorMessage } from "../lib/api";
import { contextPreview } from "../lib/context-preview";
import { dateFormat } from "../lib/format";
import { t } from "../lib/i18n";
import { LatestRequest } from "../lib/requests";
import { prepareScan, scan } from "../lib/store";
import { NativeErrorDetail } from "./NativeErrorDetail";
import { ProviderAcquisition } from "./ProviderAcquisition";

export function scanNeedsVerification(error: ApiError) {
  return typeof error.detail === "object" && error.detail !== null
    && "collection-stopped" in error.detail && error.detail["collection-stopped"] === "cancellation-unconfirmed";
}

const SUMMARY_CHARACTERS = 220;

export function scanFailureSummary(error: ApiError): string {
  return contextPreview((error.hint || error.message).replace(/\s+/gu, " ").trim(), SUMMARY_CHARACTERS).text;
}

export function ScanFailure({ name, error, acquisition, nativeDetail, recoveryRoute }: {
  name: string; error: ApiError; acquisition?: ProviderAcquisitionReport | null; nativeDetail?: string; recoveryRoute?: ScanRecoveryRoute;
}) {
  const paused = scanNeedsVerification(error);
  const summary = scanFailureSummary(error);
  return (
    <section className="scan-failure">
      <h2>{paused ? t("ui.scan_recovery.paused") : t("ui.app.scan_failed", { name: recoveryRoute?.name ?? name })}</h2>
      {paused && recoveryRoute
        ? <ScanRecovery key={recoveryRoute.revision} name={name} target={recoveryRoute} />
        : <>
        <p className="selectable">{summary}</p>
        <NativeErrorDetail text={nativeDetail} />
        {!paused && <button type="button" className="btn" onClick={() => scan(name, recoveryRoute)}>{t("ui.common.try_again")}</button>}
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

function ScanRecovery({ name, target }: { name: string; target: ScanRecoveryRoute }) {
  const owner = useRef(new LatestRequest()).current;
  const [recovery, setRecovery] = useState<ScanRecoveryStatus | null>(null);
  const [verified, setVerified] = useState(false);
  const [busy, setBusy] = useState(true);
  const [failure, setFailure] = useState<string | null>(null);
  const inspect = useCallback(async () => {
    const current = owner.start();
    setBusy(true);
    setVerified(false);
    setFailure(null);
    setRecovery(null);
    try {
      const recovery = await (await api()).scanRecoveryStatus(target);
      if (current()) setRecovery(recovery);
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
  const canRetry = recovery?.can_retry === true && name === target.name;
  async function resume() {
    if (busy || !verified || !id || !status?.source_quiescence_required) return;
    const scanAfterVerification = canRetry ? prepareScan(name, target) : null;
    const current = owner.start();
    setBusy(true);
    try {
      const client = await api();
      if (!current()) return;
      await client.acknowledgeScanQuiescence(target, id, true);
      if (!current()) return;
      if (scanAfterVerification) await scanAfterVerification();
      else await inspect();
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
    {status?.source_quiescence_required && id && route && <>
      <dl className="selectable">
        <dt>{t("ui.scan_recovery.request")}</dt>
        <dd>{route.kind === "saved-connection" ? route.name : route.kind === "saved-connection-test"
          ? t("ui.scan_recovery.saved_test", { name: route.name }) : t("ui.scan_recovery.unsaved_test")}</dd>
        {recovery?.current_name && recovery.current_name !== (route.kind === "unsaved-connection-test" ? null : route.name) && <>
          <dt>{t("ui.scan_recovery.current_name")}</dt><dd>{recovery.current_name}</dd>
        </>}
        {time != null && <><dt>{t("ui.scan_recovery.recorded")}</dt><dd>{dateFormat({ dateStyle: "medium", timeStyle: "medium" }).format(time * 1000)}</dd></>}
        <dt>{t("ui.scan_recovery.observation")}</dt><dd><code>{id}</code></dd>
      </dl>
      <p>{t("ui.scan_recovery.verify")}</p>
      <label><input type="checkbox" disabled={busy} checked={verified} onChange={(event) => setVerified(event.target.checked)} />{t("ui.scan_recovery.verified")}</label>
    </>}
    {recovery && !canRetry && <p>{t("ui.scan_recovery.route_changed")}</p>}
    {status && !status.source_quiescence_required && <p>{t("ui.scan_recovery.clear")}</p>}
    {failure && <p role="alert">{failure}</p>}
    <div className="actions">
      {status?.source_quiescence_required && id && route && <button type="button" className="btn primary" disabled={!verified || busy} onClick={() => void resume()}>{t(canRetry ? "ui.scan_recovery.resume" : "ui.scan_recovery.acknowledge")}</button>}
      {canRetry && status && !status.source_quiescence_required && <button type="button" className="btn" onClick={() => scan(name, target)}>{t("ui.common.try_again")}</button>}
      <button type="button" className="btn" disabled={busy} onClick={() => void inspect()}>{t("ui.scan_recovery.refresh")}</button>
    </div>
  </>;
}
