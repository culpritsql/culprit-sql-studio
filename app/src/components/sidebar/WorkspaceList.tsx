import { Plus } from "lucide-react";
import { useRef } from "react";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { WarehouseConnectionInfo } from "../../gen/WarehouseConnectionInfo";
import { environmentLabel, groupByEnvironment } from "../../lib/environments";
import { t } from "../../lib/i18n";
import { useOverflowEdges } from "../../lib/overflow-edges";
import { isArchiveWeb } from "../../lib/api";
import { openArchive, sameArchive, showConnections, switchToConnection, useStore, useWorkspace, type Workspace } from "../../lib/store";
import { EngineBadge } from "../EngineBadge";
import { ArchiveMark } from "../ArchiveMark";
import { archiveName, archiveStore } from "../archive-names";

/** Saved connections and archives. The heading stays put while the list scrolls under it, faded where rows are cut. */
export function WorkspaceList() {
  const connections = useStore((s) => s.connections);
  const archives = useStore((s) => s.archives) ?? [];
  const workspace = useWorkspace();
  const list = useRef<HTMLDivElement>(null);
  const edges = useOverflowEdges(list);
  if (connections.length === 0 && archives.length === 0) return null;
  const fade = `${edges.top ? " sidebar-list-fade-top" : ""}${edges.bottom ? " sidebar-list-fade-bottom" : ""}`;
  return (
    <div className="sidebar-workspaces">
      {isArchiveWeb() ? <GroupHead label={t("ui.archives.title")} /> :
        <GroupHead label={t("ui.common.view.connections")} addLabel={t("ui.sidebar.add_connection")} onAdd={() => showConnections("new")} />}
      <div ref={list} className={`sidebar-list${fade}`}>
        {groupByEnvironment(connections).flatMap((group) => group.items).map((connection) => (
          <ConnectionRow key={connection.name} connection={connection} workspace={workspace} />
        ))}
        {archives.length > 0 && (
          <>
            {!isArchiveWeb() && <GroupHead label={t("ui.archives.title")} addLabel={t("ui.sidebar.add_archive")} onAdd={() => showConnections("archive")} />}
            {archives.map((archive) => (
              <ArchiveRow key={JSON.stringify(archive.reference)} archive={archive} workspace={workspace} />
            ))}
          </>
        )}
      </div>
    </div>
  );
}

function GroupHead({ label, addLabel, onAdd }: { label: string; addLabel?: string; onAdd?: () => void }) {
  return (
    <div className="sidebar-group-head">
      <span>{label}</span>
      {onAdd && <button type="button" className="sidebar-group-add" onClick={onAdd} aria-label={addLabel} title={addLabel}>
        <Plus size={13} aria-hidden />
      </button>}
    </div>
  );
}

function ConnectionRow({ connection, workspace }: { connection: ConnectionInfo; workspace: Workspace }) {
  const open = workspace.kind === "connection" && workspace.name === connection.name;
  return (
    <button type="button" className={`nav-item sidebar-row ${open ? "active" : ""}`} aria-current={open ? "true" : undefined}
      title={`${connection.display} · ${environmentLabel(connection.environment)}`} onClick={() => switchToConnection(connection.name)}>
      <EngineBadge engine={connection.engine} environment={connection.environment} product={connection.last_report?.product} decorative />
      <span className="sidebar-row-name">{connection.name}</span>
      {connection.last_report && <span className="count">{connection.last_report.opportunities}</span>}
    </button>
  );
}

function ArchiveRow({ archive, workspace }: { archive: WarehouseConnectionInfo; workspace: Workspace }) {
  const open = workspace.kind === "archive" && sameArchive(workspace.archive, archive.reference);
  const name = archiveName(archive.reference.name);
  return (
    <button type="button" className={`nav-item sidebar-row ${open ? "active" : ""}`} aria-current={open ? "true" : undefined}
      title={t("ui.sidebar.archive_title", { name, store: archiveStore(archive) })} onClick={() => openArchive(archive.reference)}>
      <ArchiveMark />
      <span className="sidebar-row-name">{name}</span>
    </button>
  );
}
