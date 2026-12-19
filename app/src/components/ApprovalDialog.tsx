import { Clock, RotateCcw, ShieldAlert, ShieldCheck, UserRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { ApprovalRequest } from "../gen/ApprovalRequest";
import { dialogApi, errorMessage } from "../lib/api";
import type { ApprovalQueueApi } from "../lib/api/approvals";
import { environmentLabel } from "../lib/environments";
import { t } from "../lib/i18n";
import { admitEngine } from "../lib/engines";
import { EngineRefusal } from "./EngineBoundary";
import { getState, useStore } from "../lib/store";
import { pollResource } from "../lib/use-resource";
import { EngineBadge } from "./EngineBadge";
import { Sql } from "@culpritsql/plan-viewer";
import { keys } from "../lib/keys";
import { Dialog } from "./ui/Dialog";
import "./approval-dialog.css";

const POLL_MS = 1000;

/** Reuse the queue's client for both its heartbeat and time-sensitive decisions. */
function useApprovalQueue() {
  const [queue, setQueue] = useState<{ client: ApprovalQueueApi; requests: ApprovalRequest[] }>();
  useEffect(() => {
    let client: ApprovalQueueApi | undefined;
    return pollResource({
      intervalMs: POLL_MS,
      load: async (_, signal) => {
        client ??= await dialogApi(signal);
        signal.throwIfAborted();
        return { client, requests: await client.pendingApprovals() };
      },
      classify: errorMessage,
      publish: (result) => {
        // A failed initialization or heartbeat keeps the last queue visible until the next poll.
        if (result.status === "ready") setQueue(result.value);
        return "repeat";
      },
    });
  }, []);
  return queue;
}

/**
 * Statements coding agents want to run through `culprit mcp`, one at a time. Polling also tells the MCP server someone
 * is here to answer; without the app open, agents are told to ask the person to open it. Deny is the default action.
 */
export default function ApprovalDialog() {
  const queue = useApprovalQueue();
  const [answered, setAnswered] = useState<Set<string>>(() => new Set());
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const connections = useStore((s) => s.connections);
  const deny = useRef<HTMLButtonElement>(null);

  const waiting = queue?.requests.filter((r) => !answered.has(r.id)) ?? [];
  const request = waiting[0] ?? null;
  const requestId = request?.id ?? null;

  useEffect(() => {
    if (requestId === null) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [requestId]);

  const decide = async (approved: boolean) => {
    if (!request || !queue) return;
    try {
      if (approved) {
        const target = getState().connections.find((connection) => connection.name === request.connection);
        if (!target || !admitEngine(target.engine) || Date.parse(request.expires_at) <= Date.now()) return;
      }
      setAnswered((s) => new Set(s).add(request.id));
      await queue.client.decideApproval(request.id, request.hash, approved);
      setError(null);
    } catch (e) {
      setError(errorMessage(e).message);
    }
  };

  const secondsLeft = request ? Math.max(0, Math.ceil((Date.parse(request.expires_at) - now) / 1000)) : 0;
  const expiredFor = useRef<string | null>(null);
  useEffect(() => {
    if (request && secondsLeft === 0 && expiredFor.current !== request.id) {
      expiredFor.current = request.id;
      decide(false);
    }
  });

  if (!request) {
    return error ? (
      <div className="toast" role="status">
        {error}
      </div>
    ) : null;
  }

  const production = request.environment === "production";
  const target = connections.find((c) => c.name === request.connection);
  const engine = target?.engine;
  const supported = engine !== undefined && admitEngine(engine) !== undefined;
  const total = Math.max(1, (Date.parse(request.expires_at) - Date.parse(request.requested_at)) / 1000);
  const subtitle = (
    <>
      {engine && <EngineBadge engine={engine} environment={request.environment} product={target?.last_report?.product} />}
      <b>{request.connection}</b>
      <span className={`env-chip env-${request.environment}`}>{environmentLabel(request.environment)}</span>
      <span>{t("ui.approval_dialog.via", { tool: request.tool })}</span>
    </>
  );
  return (
    <Dialog role="alertdialog" size="lg" tone={production ? "danger" : "caution"} icon={<ShieldAlert size={18} />}
      title={t("ui.approval_dialog.title", { client: request.client })} subtitle={subtitle} className="approval-dialog"
      closeLabel={t("ui.approval_dialog.deny")} initialFocus={deny} onClose={() => void decide(false)}
      onKeyDown={(e) => {
        if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
          // A plain Enter lands on Deny (focused); approving takes the deliberate chord.
          e.preventDefault();
          void decide(true);
        }
      }}
      footerStart={<span className="approval-dialog-countdown" aria-live="polite">
        {waiting.length > 1 ? t("ui.approval_dialog.countdown_waiting", { seconds: String(secondsLeft), more: String(waiting.length - 1) }) : t("ui.approval_dialog.countdown", { seconds: String(secondsLeft) })}
      </span>}
      footer={<>
        <button ref={deny} type="button" className="btn" onClick={() => void decide(false)}>
          {t("ui.approval_dialog.deny")} <span className="kbd">Esc</span>
        </button>
        {supported && secondsLeft > 0 && <button type="button" className={`btn ${production ? "danger" : "primary"}`} onClick={() => void decide(true)}>
          {t("ui.approval_dialog.run_once")} <span className="kbd">{keys("⌘↵")}</span>
        </button>}
      </>}>
      <div className="approval-timer" aria-hidden="true">
        <span style={{ transform: `scaleX(${secondsLeft / total})` }} />
      </div>
      <div className="codeblock approval-dialog-sql selectable">
        <Sql text={request.sql} pretty={false} />
      </div>
      <ul className="approval-facts">
        <li><ShieldCheck size={13} aria-hidden /> {t("ui.approval_dialog.reads_only")}</li>
        <li><RotateCcw size={13} aria-hidden /> {t("ui.approval_dialog.rolled_back")}</li>
        <li><Clock size={13} aria-hidden /> {t("ui.approval_dialog.limits")}</li>
        <li><UserRound size={13} aria-hidden /> {t("ui.approval_dialog.login")}</li>
      </ul>
      {production && <p className="approval-prod">{t("ui.approval_dialog.production")}</p>}
      {engine && !supported && <EngineRefusal engine={engine} />}
    </Dialog>
  );
}
