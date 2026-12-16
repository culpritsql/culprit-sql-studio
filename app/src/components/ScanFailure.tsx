import { CircleAlert, CirclePause, Copy } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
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
import { StatePanel } from "./ui/StatePanel";
import { copyAndTell } from "../lib/clipboard";
import "./scan-failure.css";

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

/**
 * Why the scan failed and what to do: try again (or, after a lost cancellation, verify and resume). `page` is the whole
 * view when there is no saved report; `inline` sits in the saved-report notice. `actions` adds the caller's own (Edit
 * connection). The full error is folded, read-only and copyable.
 */
export function ScanFailure({ name, error, nativeDetail, recoveryRoute, layout, actions }: {
  name: string; error: ApiError; nativeDetail?: string; recoveryRoute?: ScanRecoveryRoute; layout: "page" | "inline"; actions?: ReactNode;
}) {
  const paused = scanNeedsVerification(error);
  const stale = collectionStop(error) === "source-changed" || error.detail === "session-action-changed";
  const summary = stale ? t("ui.scan_recovery.route_changed") : scanFailureSummary(error);
  const title = paused ? t("ui.scan_recovery.paused") : t("ui.app.scan_failed", { name: recoveryRoute?.name ?? name });
  const recovering = paused && recoveryRoute;
  const body = recovering
    ? <ScanRecovery key={recoveryRoute.revision} name={name} target={recoveryRoute} />
    : <><p className="selectable">{summary}</p><NativeErrorDetail text={nativeDetail} /></>;
  const buttons = !recovering && (
    <>
      {stale ? <ReselectConnection /> : !paused && <button type="button" className="btn primary" onClick={() => scan(name, recoveryRoute)}>{t("ui.common.try_again")}</button>}
      {actions}
    </>
  );
  const fullError = !recovering && <FullError error={error} summary={summary} />;
  if (layout === "page") {
    return (
      <div className="scan-failure scan-failure-page">
        <StatePanel icon={paused ? <CirclePause size={18} /> : <CircleAlert size={18} />} tone="error" title={title} actions={buttons} details={fullError}>
          {body}
        </StatePanel>
      </div>
    );
  }
  return (
    <section className="scan-failure scan-failure-inline">
      <h2>{title}</h2>
      {body}
      {buttons && <div className="scan-failure-actions">{buttons}</div>}
      {fullError}
    </section>
  );
}

/** The error as the driver wrote it, when the summary left something out: folded, read-only, one click to copy. */
function FullError({ error, summary }: { error: ApiError; summary: string }) {
  if (error.message === summary && (!error.hint || error.hint === summary)) return null;
  const text = error.hint && error.hint !== summary && error.hint !== error.message ? `${error.message}\n\n${error.hint}` : error.message;
  return (
    <details className="scan-failure-error">
      <summary>{t("ui.scan_recovery.full_error")}</summary>
      <pre className="selectable">{text}</pre>
      <button type="button" className="btn small" onClick={() => void copyAndTell(text, t("ui.common.copied"))}>
        <Copy size={12} aria-hidden />{t("ui.common.copy")}
      </button>
    </details>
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
    <div className="scan-failure-actions">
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
