import { TriangleAlert } from "lucide-react";
import { useRef, useState } from "react";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import { t } from "../lib/i18n";
import { tx } from "../lib/message-parts";
import type { PendingRun } from "../lib/run-batch";
import { Dialog } from "./ui/Dialog";
import "./confirm-run.css";

const PREVIEW_LINES = 14;

/**
 * Asked before a statement that changes data runs on production. Cancel has focus; a statement that touches every row
 * or removes an object also needs the connection's name typed, so a reflexive Enter can't run it.
 */
export function ConfirmRun({ pending, connection, onCancel, onConfirm }: { pending: PendingRun; connection: ConnectionInfo; onCancel: () => void; onConfirm: () => void }) {
  const { check, sql, lint = [] } = pending;
  const risky = Boolean(check.warning || check.problem || lint.length > 0);
  const [typed, setTyped] = useState("");
  const cancel = useRef<HTMLButtonElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const ready = !risky || typed.trim() === connection.name;

  const lines = sql.split("\n");
  const preview = lines.length > PREVIEW_LINES ? [...lines.slice(0, PREVIEW_LINES), t("ui.confirm_run.more_lines", { count: lines.length - PREVIEW_LINES })].join("\n") : sql;
  const pill = <span className="env-pill production">{connection.name}</span>;

  return (
    <Dialog role="alertdialog" tone="danger" icon={<TriangleAlert size={18} />} title={t("ui.confirm_run.title")}
      subtitle={check.verb ? tx("ui.confirm_run.runs_on", { verb: check.verb }, { connection: pill }) : tx("ui.confirm_run.statement_runs_on", {}, { connection: pill })}
      initialFocus={risky ? input : cancel} onClose={onCancel}
      footer={<>
        <button type="button" ref={cancel} className="btn" onClick={onCancel}>{t("ui.common.cancel")}</button>
        <button type="button" className="btn danger" disabled={!ready} onClick={onConfirm}>{t("ui.confirm_run.run_on", { connection: connection.name })}</button>
      </>}>
      {(check.warning || check.problem) && <p className="confirm-run-warning">{check.problem ?? check.warning}</p>}
      {lint.map((finding) => (
        <div key={finding.id} className="confirm-run-warning">
          <b>{finding.title}</b>
          {finding.fix?.summary && <span>{finding.fix.summary}</span>}
        </div>
      ))}
      <pre className="confirm-run-sql">{preview}</pre>
      {risky && (
        <label className="confirm-run-type">
          {tx("ui.confirm_run.type_name", {}, { connection: <b>{connection.name}</b> })}
          <input ref={input} value={typed} onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => e.key === "Enter" && ready && onConfirm()} spellCheck={false} autoComplete="off" />
        </label>
      )}
    </Dialog>
  );
}
