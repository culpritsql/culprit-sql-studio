import { CircleAlert, CircleArrowUp, GitCompareArrows, RotateCw, Search } from "lucide-react";
import { useStore } from "../lib/store";
import { openView, setPalette } from "../lib/navigation";
import { t } from "../lib/i18n";
import { keys } from "../lib/keys";
import { installUpdate, restartToUpdate, useUpdate } from "../lib/updates";
import { SettingsPopover } from "./sidebar/SettingsPopover";
import { WorkspaceList } from "./sidebar/WorkspaceList";
import { PLANS_KEY, WorkspaceNav } from "./sidebar/WorkspaceNav";
import { WorkspaceSwitcher } from "./sidebar/WorkspaceSwitcher";
import { Spinner } from "./ui/Spinner";
import "./sidebar/sidebar.css";

/** An update the app found: offered quietly at the foot of the sidebar, installed when clicked, restarted on demand. */
function UpdateItem() {
  const update = useUpdate();
  switch (update.status) {
    case "available":
      return (
        <button type="button" className="update-item" onClick={() => void installUpdate()} title={t("ui.sidebar.update_title", { version: update.info.version, current: update.info.current })}>
          <CircleArrowUp size={13} /> {t("ui.sidebar.update_to", { version: update.info.version })}
        </button>
      );
    case "downloading":
      return (
        <div className="update-item busy" role="status">
          <Spinner />
          {update.progress == null ? t("ui.sidebar.downloading", { version: update.info.version }) : t("ui.sidebar.downloading_percent", { version: update.info.version, percent: Math.round(update.progress * 100) })}
        </div>
      );
    case "ready":
      return (
        <button type="button" className="update-item" onClick={() => void restartToUpdate()} title={t("ui.sidebar.restart_title", { version: update.info.version })}>
          <RotateCw size={13} /> {t("ui.sidebar.restart_to_update")}
        </button>
      );
    case "failed":
      return (
        <button type="button" className="update-item failed" onClick={() => void installUpdate()} title={`${update.error} ${t("ui.sidebar.click_to_retry")}`}>
          <CircleAlert size={13} /> {t("ui.sidebar.update_failed")}
        </button>
      );
    default:
      return null;
  }
}

/** Plans works on any plan, from any workspace. */
function ToolsNav() {
  const current = useStore((s) => s.view === "plans");
  return (
    <>
      <div className="sidebar-group-head">{t("ui.sidebar.tools")}</div>
      <nav className="nav" aria-label={t("ui.sidebar.tools")}>
        <button type="button" className={`nav-item ${current ? "active" : ""}`} aria-current={current ? "page" : undefined}
          title={t("ui.sidebar.nav_key", { view: t("ui.common.view.plans"), key: PLANS_KEY })} onClick={() => openView("plans")}>
          <GitCompareArrows size={15} />
          {t("ui.common.view.plans")}
        </button>
      </nav>
    </>
  );
}

export function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-drag" data-tauri-drag-region />
      <WorkspaceSwitcher />
      <button type="button" className="side-search" onClick={() => setPalette(true)} aria-label={keys(t("ui.sidebar.search_label"))}>
        <Search size={13} /> <span className="side-search-text">{t("ui.sidebar.search")}</span> <span className="kbd">{keys("⌘K")}</span>
      </button>
      <WorkspaceNav />
      <WorkspaceList />
      <div className="sidebar-bottom">
        <ToolsNav />
        <div className="sidebar-foot">
          <UpdateItem />
          <SettingsPopover />
        </div>
      </div>
    </aside>
  );
}
