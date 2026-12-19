import { Activity, CircleDot, Gauge, ListOrdered, Rows3, SquareTerminal, Table2 } from "lucide-react";
import type { ReactNode } from "react";
import { can } from "../../lib/engines";
import { t } from "../../lib/i18n";
import { currentReport, useStore, useWorkspace, type ArchiveMode, type View } from "../../lib/store";
import { openArchiveMode, openView } from "../../lib/navigation";

type ConnectionView = { view: View; label: () => string; key: string; icon: ReactNode };

/** The key that opens Plans, from any workspace. */
export const PLANS_KEY = "7";

/** A connection's views, in the order their number keys open them. */
export const CONNECTION_VIEWS: ConnectionView[] = [
  { view: "dashboard", label: () => t("ui.common.view.dashboard"), key: "1", icon: <Gauge size={15} /> },
  { view: "overview", label: () => t("ui.common.view.findings"), key: "2", icon: <CircleDot size={15} /> },
  { view: "queries", label: () => t("ui.common.view.queries"), key: "3", icon: <ListOrdered size={15} /> },
  { view: "live", label: () => t("ui.common.view.live"), key: "4", icon: <Activity size={15} /> },
  { view: "schema", label: () => t("ui.common.view.schema"), key: "5", icon: <Table2 size={15} /> },
  { view: "editor", label: () => t("ui.common.view.editor"), key: "6", icon: <SquareTerminal size={15} /> },
];

const ARCHIVE_MODES: { mode: ArchiveMode; label: () => string; icon: ReactNode }[] = [
  { mode: "fleet", label: () => t("ui.archives.mode.fleet"), icon: <Gauge size={15} /> },
  { mode: "publications", label: () => t("ui.archives.mode.publications"), icon: <Rows3 size={15} /> },
];

/** The views of what is open: a connection's, or an open archive's two modes. Nothing of the other kind leaks in. */
export function WorkspaceNav() {
  const workspace = useWorkspace();
  if (workspace.kind === "connection") return <ConnectionNav name={workspace.name} />;
  if (workspace.kind === "archive" && workspace.archive) return <ArchiveNav />;
  return null;
}

function ConnectionNav({ name }: { name: string }) {
  const view = useStore((s) => s.view);
  const engine = useStore((s) => s.connections.find((c) => c.name === name)?.engine);
  const opportunities = useStore((s) => currentReport(s)?.summary.opportunities);
  const shown = CONNECTION_VIEWS.filter((item) => item.view !== "live" || !engine || can(engine, "sessions"));
  return (
    <nav className="nav" aria-label={name}>
      {shown.map((item) => (
        <button type="button" key={item.view} className={`nav-item ${view === item.view ? "active" : ""}`}
          aria-current={view === item.view ? "page" : undefined}
          title={t("ui.sidebar.nav_key", { view: item.label(), key: item.key })} onClick={() => openView(item.view)}>
          {item.icon}
          {item.label()}
          {item.view === "overview" && opportunities != null && <span className="count">{opportunities}</span>}
        </button>
      ))}
    </nav>
  );
}

function ArchiveNav() {
  const view = useStore((s) => s.view);
  const mode = useStore((s) => s.archiveMode);
  return (
    <nav className="nav" aria-label={t("ui.archives.title")}>
      {ARCHIVE_MODES.map((item) => {
        const current = view === "archives" && mode === item.mode;
        return (
          <button type="button" key={item.mode} className={`nav-item ${current ? "active" : ""}`}
            aria-current={current ? "page" : undefined} onClick={() => openArchiveMode(item.mode)}>
            {item.icon}
            {item.label()}
          </button>
        );
      })}
    </nav>
  );
}
