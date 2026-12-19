import { ChevronsUpDown, Database, LayoutGrid, Plus } from "lucide-react";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { WarehouseConnectionInfo } from "../../gen/WarehouseConnectionInfo";
import { groupByEnvironment } from "../../lib/environments";
import { t } from "../../lib/i18n";
import { isArchiveWeb } from "../../lib/api";
import { currentReport, openArchive, sameArchive, showConnections, switchToConnection, useStore, useWorkspace, type Workspace } from "../../lib/store";
import { EngineBadge } from "../EngineBadge";
import { Menu, MenuGroup, MenuItem, MenuSeparator } from "../ui/Menu";
import { ArchiveMark } from "../ArchiveMark";
import { archiveName, archiveStore } from "../archive-names";

/** What is open (a connection or an archive), and a menu to switch to any other or manage them. */
export function WorkspaceSwitcher() {
  const workspace = useWorkspace();
  const connections = useStore((s) => s.connections);
  const archives = useStore((s) => s.archives) ?? [];
  return (
    <Menu label={t("ui.sidebar.switch")} nameFromContent align="stretch" triggerClassName="conn-switch" className="sidebar-switch-menu"
      trigger={<><SwitcherFace workspace={workspace} archives={archives} /><ChevronsUpDown size={14} className="chev" aria-hidden /></>}>
      {connections.length > 0 && (
        <MenuGroup label={t("ui.common.view.connections")}>
          {groupByEnvironment(connections).flatMap((group) => group.items).map((connection) => (
            <ConnectionItem key={connection.name} connection={connection} workspace={workspace} />
          ))}
        </MenuGroup>
      )}
      {archives.length > 0 && (
        <MenuGroup label={t("ui.archives.title")}>
          {archives.map((archive) => <ArchiveItem key={JSON.stringify(archive.reference)} archive={archive} workspace={workspace} />)}
        </MenuGroup>
      )}
      {(connections.length > 0 || archives.length > 0) && <MenuSeparator />}
      {isArchiveWeb() ? (
        <MenuItem icon={<LayoutGrid size={14} />} onSelect={() => openArchive(null)}>{t("ui.archives.title")}</MenuItem>
      ) : <>
        <MenuItem icon={<LayoutGrid size={14} />} onSelect={() => showConnections()}>{t("ui.sidebar.manage")}</MenuItem>
        <MenuItem icon={<Plus size={14} />} onSelect={() => showConnections("archive")}>{t("ui.sidebar.add_archive")}</MenuItem>
      </>}
    </Menu>
  );
}

function ConnectionItem({ connection, workspace }: { connection: ConnectionInfo; workspace: Workspace }) {
  return (
    <MenuItem checked={workspace.kind === "connection" && workspace.name === connection.name}
      icon={<EngineBadge engine={connection.engine} environment={connection.environment} product={connection.last_report?.product} decorative />}
      onSelect={() => switchToConnection(connection.name)}>
      {connection.name}
    </MenuItem>
  );
}

function ArchiveItem({ archive, workspace }: { archive: WarehouseConnectionInfo; workspace: Workspace }) {
  return (
    <MenuItem checked={workspace.kind === "archive" && sameArchive(workspace.archive, archive.reference)} icon={<ArchiveMark />}
      onSelect={() => openArchive(archive.reference)}>
      {archiveName(archive.reference.name)}
    </MenuItem>
  );
}

function SwitcherFace({ workspace, archives }: { workspace: Workspace; archives: WarehouseConnectionInfo[] }) {
  if (workspace.kind === "archive") {
    const open = workspace.archive && archives.find((archive) => sameArchive(archive.reference, workspace.archive));
    return (
      <>
        <ArchiveMark size="md" />
        <span className="sidebar-switch-text">
          <span className="name">{workspace.archive ? archiveName(workspace.archive.name) : t("ui.archives.title")}</span>
          <span className="sub">{open ? t("ui.sidebar.archive_sub", { store: archiveStore(open) }) : t("ui.archives.context")}</span>
        </span>
      </>
    );
  }
  if (workspace.kind === "connection") return <ConnectionFace name={workspace.name} />;
  return (
    <>
      <span className="sidebar-empty-mark" aria-hidden><Database size={15} /></span>
      <span className="sidebar-switch-text">
        <span className="name">{t("ui.sidebar.no_connection")}</span>
        <span className="sub">{t("ui.sidebar.choose_database")}</span>
      </span>
    </>
  );
}

function ConnectionFace({ name }: { name: string }) {
  const connection = useStore((s) => s.connections.find((c) => c.name === name));
  const server = useStore((s) => currentReport(s)?.snapshot.server);
  return (
    <>
      {connection && <EngineBadge engine={connection.engine} environment={connection.environment} product={server?.product ?? connection.last_report?.product} size="md" decorative />}
      <span className="sidebar-switch-text">
        <span className="name">{name}</span>
        {/* Product and database a line each, so a long database name isn't cut off behind the product. */}
        {server ? (
          <>
            <span className="sub">{server.product}</span>
            <span className="sub">{server.database}</span>
          </>
        ) : (
          <span className="sub">{connection?.display ?? t("ui.sidebar.choose_database")}</span>
        )}
      </span>
    </>
  );
}
