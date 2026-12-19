import { TriangleAlert } from "lucide-react";
import { useLayoutEffect, useState } from "react";
import { type PlanLook, rememberedLook, rememberLook } from "@culpritsql/plan-viewer";
import { ConfirmRun } from "../components/ConfirmRun";
import { SavedRail } from "../components/SavedRail";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import { t } from "../lib/i18n";
import { slot, withElements } from "../lib/message-parts";
import { remember, rememberedChoice } from "../lib/prefs";
import { useLiveLint, useSplit } from "./editor/hooks";
import { LintPanel } from "./editor/LintPanel";
import { EmptyOutput, OutputPane } from "./editor/OutputPane";
import { TabStrip } from "./editor/TabStrip";
import { editorKeyboard } from "./editor/tab-views";
import { Toolbar } from "./editor/Toolbar";
import { useEditorCatalog } from "./editor/use-editor-catalog";
import { useEditorLibrary } from "./editor/use-editor-library";
import { useEditorSession } from "./editor/use-editor-session";

const RAIL_KEY = "culprit.editor.rail";

export default function Editor({ connection }: { connection: ConnectionInfo }) {
  const [keyboard] = useState(editorKeyboard);
  const catalog = useEditorCatalog(connection);
  const session = useEditorSession(connection, catalog.language, keyboard.keys);
  const { active, views, runs, persistenceError } = session;
  const library = useEditorLibrary(connection, session);
  const lint = useLiveLint(connection.name, active, views.view);
  const { split, body, pointers, keys: splitKeys } = useSplit();
  const [rail, setRail] = useState(() => rememberedChoice(RAIL_KEY, "open", ["open", "closed"] as const));
  const [look, setLook] = useState<PlanLook>(rememberedLook);
  const production = connection.environment === "production";
  const { asking } = runs;
  const savedFor = library.current?.connection;
  const run = () => void runs.run();
  const newTab = () => session.create();

  useLayoutEffect(() => keyboard.connect({
    run, explain: runs.explain, save: library.save, newTab,
    closeTab: () => session.close(session.currentTab().id),
    cycle: session.cycle,
  }));

  const toggleRail = () => {
    const next = rail === "open" ? "closed" : "open";
    setRail(next);
    remember(RAIL_KEY, next);
  };

  return (
    <div className="view editor-view">
      <TabStrip
        tabs={session.tabs}
        activeId={active.id}
        dirty={library.dirty}
        production={production}
        railOpen={rail === "open"}
        onToggleRail={toggleRail}
        onActivate={session.activate}
        onClose={session.close}
        onNew={newTab}
      />
      {session.offerRecovery && !persistenceError && <div className="editor-storage-error">
        <span>{t("ui.editor_tabs.legacy_notice")}</span>
        <button type="button" className="btn" onClick={session.recover}>{t("ui.editor_tabs.recover")}</button>
        <button type="button" className="btn ghost" onClick={session.dismissRecovery}>{t("ui.common.dismiss")}</button>
      </div>}
      {persistenceError && <div className="editor-storage-error" role="alert">
        <TriangleAlert size={15} /><span>{persistenceError}</span>
        <button type="button" className="btn" onClick={() => library.save()}>{t("ui.editor.save_query")}</button>
      </div>}
      <div className="editor-main">
        {rail === "open" && (
          <SavedRail current={connection} saved={library.saved} active={active.saved} onOpen={library.open}
            onRenamed={library.rename} onDeleted={library.remove} />
        )}
        <div className="editor-work">
          <Toolbar
            engine={connection.engine}
            production={production}
            savedName={active.saved}
            naming={library.naming}
            onNaming={library.setNaming}
            onRun={run}
            onExplain={runs.explain}
            onSave={library.save}
            onCancelNaming={views.focus}
            catalogBusy={catalog.busy}
            tables={catalog.tables}
            onRefreshCatalog={catalog.refresh}
          />
          {savedFor && savedFor !== connection.name && (
            <div className="editor-note">
              {withElements(t("ui.editor.saved_elsewhere", { saved: slot(0), running: slot(1) }), [<b key="saved">{savedFor}</b>, <b key="running">{connection.name}</b>])}
            </div>
          )}
          <LintPanel {...lint} />
          <div className="editor-body" ref={body}>
            <div className="editor-host" ref={views.host} style={{ flex: `0 0 ${split * 100}%` }} />
            <div className="editor-splitter" {...pointers} onKeyDown={splitKeys} role="separator" tabIndex={0} aria-orientation="horizontal"
              aria-label={t("ui.editor.splitter")} aria-valuemin={20} aria-valuemax={80} aria-valuenow={Math.round(split * 100)} />
            <div className="editor-output">
              <OutputPane
                empty={<EmptyOutput saved={(library.saved ?? []).filter((q) => q.connection === connection.name).slice(0, 4)} onOpen={library.open} />}
                output={runs.output}
                nativeDetail={runs.nativeDetail}
                look={look}
                onLook={(next) => {
                  setLook(next);
                  rememberLook(next);
                }}
              />
            </div>
          </div>
        </div>
      </div>
      {asking && (
        <ConfirmRun
          key={asking.tab}
          pending={asking.pending}
          connection={connection}
          onCancel={() => {
            runs.cancel(asking.tab);
            views.focus();
          }}
          onConfirm={() => void runs.confirm(asking.tab)}
        />
      )}
    </div>
  );
}
