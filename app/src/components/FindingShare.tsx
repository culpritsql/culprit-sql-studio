import { Prose } from "@culpritsql/plan-viewer";
import { CircleAlert, CircleCheck, ClipboardCopy, FileCode, Hash, Info, RotateCw, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { Finding } from "../gen/Finding";
import type { Report } from "../gen/Report";
import type { VerifiedFinding } from "../gen/VerifiedFinding";
import { api, operationError, type ApiError } from "../lib/api";
import { copyAndTell } from "../lib/clipboard";
import { Spinner } from "./ui/Spinner";
import { language, subscribe, t } from "../lib/i18n";
import { displayedConnection, stillDisplayed } from "../lib/report-requests";
import { LatestRequest } from "../lib/requests";
import { deliver, exportOptions } from "../lib/share";
import { currentReport, getState, shownConnection, showVerifiedReport } from "../lib/store";
import { ShareMenu } from "./ShareMenu";

import { NativeErrorDetail } from "./NativeErrorDetail";

type Result = { status: "running" } | { status: "done"; item: VerifiedFinding; summary: string; newCount: number; afterReportId: string | null } | { status: "error"; error: ApiError; nativeDetail?: string };

/** "Share" (copy for a PR, save HTML, copy the finding's ID) for the action bar. */
export function FindingShareMenu({ report, finding }: { report: Report; finding: Finding }) {
  const name = report.snapshot.connection;
  return (
    <ShareMenu
      actions={[
        {
          id: "md",
          icon: <ClipboardCopy size={15} />,
          label: t("ui.finding_share.copy_pr"),
          hint: t("ui.finding_share.copy_pr_hint"),
          redacts: true,
          run: (redact) => {
            const target = shownConnection(name);
            return deliver(
              api().then((c) => c.exportFinding(target, report.snapshot.id, finding.id, "markdown", exportOptions(redact))),
              "copy",
              redact,
            );
          },
        },
        {
          id: "html",
          icon: <FileCode size={15} />,
          label: t("ui.finding_share.save_html"),
          hint: t("ui.finding_share.save_html_hint"),
          redacts: true,
          run: (redact) => {
            const target = shownConnection(name);
            return deliver(
              api().then((c) => c.exportFinding(target, report.snapshot.id, finding.id, "html", exportOptions(redact))),
              "save",
              redact,
            );
          },
        },
        {
          // The stable ID the CLI, agents and tickets use; people never need to read it, so it is on hover only.
          id: "id",
          icon: <Hash size={15} />,
          label: t("ui.finding_share.copy_id"),
          hint: t("ui.finding_share.copy_id_hint"),
          title: finding.id,
          run: () => copyAndTell(finding.id, t("ui.common.copied")),
        },
      ]}
    />
  );
}

/** "Verify fix": re-scan and say whether this finding is gone, without leaving it. No single-key shortcut: it scans
 * the database again, and `v` is What changed. */
export function useVerify(report: Report, finding: Finding) {
  const [result, setResult] = useState<Result | null>(null);
  const alive = useRef(true);
  const owner = useRef(new LatestRequest());
  const code = language();
  useEffect(() => {
    alive.current = true;
    const stop = subscribe(() => { owner.current.invalidate(); setResult(null); });
    return () => { alive.current = false; owner.current.invalidate(); stop(); };
  }, []);
  const run = async () => {
    const state = getState();
    const target = displayedConnection(state, report.snapshot.connection);
    if (!target || currentReport(state) !== report || result?.status === "running") return;
    const owns = owner.current.start();
    const current = () => {
      const view = getState();
      return alive.current && owns() && language() === code
        && stillDisplayed(view, target)
        && currentReport(view)?.snapshot.id === report.snapshot.id;
    };
    setResult({ status: "running" });
    try {
      const client = await api();
      if (!current()) return;
      const v = await client.verifyFindings(target, report.snapshot.id, [finding.id], true);
      if (!current()) return;
      if (v.before_report_id !== report.snapshot.id) throw new Error(t("ui.population_picker.report_scope_mismatch"));
      const item = v.findings[0];
      if (!item) throw new Error(t("ui.finding_share.no_status"));
      setResult({ status: "done", item, summary: v.summary, newCount: v.new_findings.length, afterReportId: v.after_report_id ?? null });
    } catch (e) {
      if (current()) {
        const { error, nativeDetail } = operationError(e);
        setResult({ status: "error", error, nativeDetail });
      }
    }
  };
  return { result, run, clear: () => { owner.current.invalidate(); setResult(null); } };
}

export function VerifyButton({ running, onRun }: { running: boolean; onRun: () => void }) {
  return (
    <button type="button" className="btn" onClick={onRun} disabled={running} title={t("ui.finding_share.verify_hint")}>
      {running ? <Spinner /> : <RotateCw size={13} />} {running ? t("ui.finding_share.verifying") : t("ui.finding_share.verify")}
    </button>
  );
}

/** The verification answer, above the action bar. */
export function VerifyResult({ result, report, onClose }: { result: Result | null; report: Report; onClose: () => void }) {
  if (!result || result.status === "running") return null;
  if (result.status === "error") {
    return (
      <div className="verify-card neutral" role="status">
        <Info size={16} />
        <div>
          <b>
            <Prose text={result.error.message} />
          </b>
          {result.error.hint && (
            <div className="muted">
              <Prose text={result.error.hint} />
            </div>
          )}
          <NativeErrorDetail text={result.nativeDetail} />
        </div>
        <button type="button" className="btn icon ghost" aria-label={t("ui.common.close")} onClick={onClose}>
          <X size={13} />
        </button>
      </div>
    );
  }
  const { item, newCount } = result;
  const tone = item.status === "fixed" ? "good" : item.status === "still-present" ? "warn" : "neutral";
  const title =
    item.status === "fixed" ? t("ui.finding_share.fixed") : item.status === "still-present" ? t("ui.finding_share.still_present") : t("ui.finding_share.cant_tell");
  const showNewScan = async () => {
    if (result.afterReportId === null) return;
    await showVerifiedReport(report, result.afterReportId);
    onClose();
  };
  return (
    <div className={`verify-card ${tone}`} role="status">
      {item.status === "fixed" ? <CircleCheck size={16} /> : item.status === "still-present" ? <CircleAlert size={16} /> : <Info size={16} />}
      <div>
        <b>{title}</b>
        {item.before && item.after && item.before !== item.after && (
          <span className="muted">
            {" "}
            {item.before} → {item.after}
          </span>
        )}
        {item.note && <div className="muted">{item.note}</div>}
        {newCount > 0 && (
          <div className="muted">
            {t("ui.finding_share.new_findings", { n: newCount })}
          </div>
        )}
        {result.afterReportId !== null && <button type="button" className="link" onClick={showNewScan}>
          {t("ui.finding_share.show_new_scan")}
        </button>}
      </div>
      <button type="button" className="btn icon ghost" aria-label={t("ui.common.close")} onClick={onClose}>
        <X size={13} />
      </button>
    </div>
  );
}
