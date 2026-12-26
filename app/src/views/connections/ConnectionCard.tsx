import { ArrowRight, Cable, Clock3, FileText, KeyRound, MoreHorizontal, Pencil, Settings2, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { EngineBadge } from "../../components/EngineBadge";
import { Menu, MenuItem } from "../../components/ui/Menu";
import type { AuthKind } from "../../gen/AuthKind";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import { api, errorMessage, isDesktop } from "../../lib/api";
import { requestPasswordPrompt } from "../../lib/password-prompt";
import { isSavedConnectionRouteCurrent } from "../../lib/saved-connection-route";
import { admitEngine, serverName, unsupportedEngineMessage } from "../../lib/engines";
import { ago, hostAndPort, moment, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import { openConnection } from "../../lib/store";
import { AgentAccessMenu } from "./card/AgentAccessMenu";
import { PasswordEditor } from "./card/PasswordEditor";
import { chooseQueryLog, QueryLogEditor } from "./card/QueryLogEditor";
import { RemoveConfirm } from "./card/RemoveConfirm";
import { RenameEditor } from "./card/RenameEditor";
import { ConnectionSettingsDialog, hasConnectionSettings } from "./ConnectionSettingsDialog";
import { SshDialog } from "./SshDialog";
import "./card/connection-card.css";
export { requestPasswordPrompt };

const AUTH_LABEL: Partial<Record<AuthKind, string>> = { entra: "Entra ID", "aws-iam": "AWS IAM" };

/** What the card's ⋯ menu has opened: an editor in its footer, or a dialog over it. */
type Editing = "none" | "rename" | "password" | "query-log" | "remove" | "settings" | "ssh";

export function ConnectionCard({ connection: c }: { connection: ConnectionInfo }) {
  const [editing, setEditing] = useState<Editing>("none");
  const [error, setError] = useState<string | null>(null);
  const done = () => setEditing("none");
  const facts = admitEngine(c.engine);
  if (!facts) return <UnsupportedCard connection={c} editing={editing} onEdit={setEditing} />;

  const product = serverName(c.engine, c.last_report?.product);
  const file = facts.connect.file;
  const database = c.database ?? (file ? c.host.split(/[\\/]/).pop() : null);
  const endpoint = file ? c.display : hostAndPort(c.host, c.port);
  // A headline with only a count (no workload, or no finding above 5% of database time) still gets a line, so every
  // scanned card has the same shape.
  const headline = c.last_report
    ? c.last_report.no_workload
      ? t("ui.connection_card.no_query_history", { reason: c.last_report.no_workload })
      : (c.last_report.takeaway ?? t("ui.connection_card.no_takeaway"))
    : c.last_report_error ?? null;
  const askPassword = async () => {
    const result = await requestPasswordPrompt(c, await api());
    if (!isSavedConnectionRouteCurrent(c)) return;
    setError(result.ok ? null : result.error);
    if (result.ok) setEditing("password");
  };
  const queryLog = async () => {
    if (!isDesktop() || c.query_log) return setEditing("query-log");
    try {
      await chooseQueryLog(c);
      setError(null);
    } catch (e) {
      setError(errorMessage(e).message);
    }
  };
  const actions = (
    <>
      <MenuItem icon={<Pencil size={13} />} onSelect={() => setEditing("rename")}>{t("ui.common.rename")}</MenuItem>
      {c.auth === "password" && !c.has_secret && <MenuItem icon={<KeyRound size={13} />} onSelect={() => void askPassword()}>{t("ui.connection_card.set_password")}</MenuItem>}
      {(file || c.query_log) && <MenuItem icon={<FileText size={13} />} hint={c.query_log?.split(/[\\/]/).pop()} onSelect={() => void queryLog()}>{t("ui.connection_card.query_log.action")}</MenuItem>}
      {facts.connect.ssh && <MenuItem icon={<Cable size={13} />} hint={c.ssh && t("ui.ssh_setting.via", { destination: c.ssh.destination })} onSelect={() => setEditing("ssh")}>{t("ui.ssh_fields.jump_host")}</MenuItem>}
      {hasConnectionSettings(c) && <MenuItem icon={<Settings2 size={13} />} onSelect={() => setEditing("settings")}>{t("ui.connection_settings.title")}</MenuItem>}
      <RemoveItem onSelect={() => setEditing("remove")} />
    </>
  );

  return (
    <article className="conn-card">
      <button type="button" className="conn-open" onClick={() => openConnection(c.name)}>
        <EngineBadge engine={c.engine} environment={c.environment} product={c.last_report?.product} size="md" />
        <span className="conn-identity">
          <strong>{c.name}</strong>
          <span className="conn-meta">{product}{database && <> · {database}</>}</span>
        </span>
        <span className="conn-count">
          {c.last_report ? <><b>{c.last_report.opportunities}</b><span>{t("ui.connection_card.opportunities", { count: c.last_report.opportunities })}</span></>
            : !c.last_report_error && <span className="conn-scan">{t("ui.connection_card.first_scan")} <ArrowRight size={12} /></span>}
        </span>
        <span className="conn-endpoint" title={c.display}>
          <span>{file ? t("ui.connection_card.file") : t("ui.connection_card.host")}</span><span>{endpoint}</span>
          {AUTH_LABEL[c.auth] && <span className="conn-auth">{AUTH_LABEL[c.auth]}</span>}
          {c.ssh && <span className="conn-auth" title={t("ui.ssh_setting.via", { destination: c.ssh.destination })}>{t("ui.ssh_setting.button")}</span>}
        </span>
        {headline && <span className="conn-summary" title={headline}>{headline}</span>}
      </button>
      <div className="conn-card-footer">
        {editing === "rename" && <RenameEditor connection={c} onDone={done} />}
        {editing === "password" && <PasswordEditor connection={c} onDone={done} />}
        {editing === "query-log" && <QueryLogEditor connection={c} onDone={done} />}
        {editing === "remove" && <RemoveConfirm connection={c} onDone={done} />}
        {!["rename", "password", "query-log", "remove"].includes(editing) && <>
          <LastScan connection={c} />
          <span className="conn-tools">
            <AgentAccessMenu connection={c} />
            <CardMenu name={c.name} actions={actions} />
          </span>
          {error && <span className="conn-card-error" role="alert">{error}</span>}
        </>}
      </div>
      {editing === "settings" && <ConnectionSettingsDialog connection={c} onClose={done} />}
      {editing === "ssh" && <SshDialog connection={c} onClose={done} />}
    </article>
  );
}

/** Everything else the card can do, behind one ⋯ so the card reads as a connection, not a toolbar. */
function CardMenu({ name, actions }: { name: string; actions: ReactNode }) {
  const label = t("ui.connection_card.actions_for", { name });
  return (
    <Menu label={label} title={label} align="end" triggerClassName="btn ghost conn-card-more" trigger={<MoreHorizontal size={14} aria-hidden />}>
      {actions}
    </Menu>
  );
}

function RemoveItem({ onSelect }: { onSelect: () => void }) {
  return <MenuItem icon={<Trash2 size={13} />} tone="danger" onSelect={onSelect}>{t("ui.common.remove")}</MenuItem>;
}

/** When the saved report was read: a day or more ago says the database may have moved on. */
function LastScan({ connection: c }: { connection: ConnectionInfo }) {
  if (!c.last_report) {
    // A report that can't be read isn't a database that nobody has scanned.
    const damaged = !!c.last_report_error;
    return (
      <span className={`conn-when ${damaged ? "stale" : ""}`}>
        <Clock3 size={12} aria-hidden />
        {damaged ? t("ui.connection_card.unreadable_report") : t("ui.connection_card.no_report")}
      </span>
    );
  }
  const old = stale(c.last_report.taken_at);
  return (
    <span className={`conn-when ${old ? "stale" : ""}`}
      title={old ? t("ui.connection_card.stale", { time: moment(c.last_report.taken_at) }) : when(c.last_report.taken_at).full}>
      <Clock3 size={12} aria-hidden />
      {t("ui.connection_card.scanned", { ago: ago(c.last_report.taken_at) })}
    </span>
  );
}

/** A saved connection this build has no support for: it can only be removed. */
function UnsupportedCard({ connection: c, editing, onEdit }: { connection: ConnectionInfo; editing: Editing; onEdit: (editing: Editing) => void }) {
  return (
    <article className="conn-card">
      <button type="button" className="conn-open" onClick={() => openConnection(c.name)}>
        <EngineBadge engine={c.engine} environment={c.environment} size="md" />
        <span className="conn-identity">
          <strong>{c.name}</strong>
          <span className="conn-meta">{c.engine}</span>
        </span>
        <span className="conn-summary">{unsupportedEngineMessage(c.engine)}</span>
      </button>
      <div className="conn-card-footer">
        {editing === "remove"
          ? <RemoveConfirm connection={c} onDone={() => onEdit("none")} />
          : <span className="conn-tools"><CardMenu name={c.name} actions={<RemoveItem onSelect={() => onEdit("remove")} />} /></span>}
      </div>
    </article>
  );
}

/** A report older than a day may describe a database that has moved on. */
function stale(iso: string): boolean {
  const time = Date.parse(iso);
  return !Number.isNaN(time) && Date.now() - time > 86_400_000;
}
