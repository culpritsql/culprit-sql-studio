import { Archive, Database, FolderOpen, Plus } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { archiveName, archiveStore } from "../components/archive-names";
import { ResourceFailure } from "../components/ResourceFailure";
import { Spinner } from "../components/ui/Spinner";
import { WorkspaceWelcome } from "../components/WorkspaceWelcome";
import { api, hostApi, isArchiveWeb } from "../lib/api";
import { archiveForms } from "../lib/archive-connection";
import type { ArchiveLoader, ArchiveManagerLoader } from "../lib/archive-reads";
import { t, useLanguage } from "../lib/i18n";
import { openArchive, recordArchives, sameArchive, useStore } from "../lib/store";
import { useResource } from "../lib/use-resource";
import { ArchiveBrowser } from "./archives/ArchiveBrowser";
import { ArchiveConnectionForm } from "./archives/ArchiveConnectionForm";
import "./archives/archives.css";

function adapterNames(entries: readonly { label: string }[], language: string) {
  return new Intl.ListFormat(language, { type: "disjunction" }).format(entries.map(({ label }) => t(label)));
}

/**
 * The archive workspace. With an archive open (chosen in the sidebar, like a connection) it browses that archive in
 * the mode the sidebar shows; with none, it lists the saved archives and offers to add one.
 */
export default function Archives({ load = hostApi, manage = isArchiveWeb() ? null : api }: {
  load?: ArchiveLoader; manage?: ArchiveManagerLoader | null;
}) {
  const language = useLanguage();
  const archive = useStore((s) => s.archive);
  const mode = useStore((s) => s.archiveMode);
  const installed = useResource(manage, async (loadClient, signal) => {
    const client = await loadClient(signal);
    signal.throwIfAborted();
    return archiveForms(await client.warehouseConnectionKinds());
  });
  const forms = installed.status === "ready" ? installed.value : null;
  const request = useMemo(() => ({ load, language }), [load, language]);
  const directory = useResource(request, async ({ load }, signal) => {
    const client = await load(signal);
    signal.throwIfAborted();
    return client.warehouseConnections(signal);
  });
  const connections = directory.status === "ready" ? directory.value : null;
  // The sidebar lists the same saved archives this view has just read.
  useEffect(() => {
    if (connections) recordArchives(connections);
  }, [connections]);
  const selected = connections?.find(({ reference }) => sameArchive(archive, reference));
  const [adding, setAdding] = useState(false);
  const addButton = useRef<HTMLButtonElement>(null);
  const returnToAdd = useRef(false);
  useEffect(() => {
    if (!adding && returnToAdd.current) {
      addButton.current?.focus();
      returnToAdd.current = false;
    }
  }, [adding]);

  if (adding && forms && manage) {
    return (
      <div className="connections archives">
        <div className="connections-inner archive-setup">
          <ArchiveConnectionForm forms={forms} client={manage} onCancel={() => {
            returnToAdd.current = true;
            setAdding(false);
          }} onSaved={(saved) => {
            setAdding(false);
            directory.reload();
            openArchive(saved.reference);
          }} />
        </div>
      </div>
    );
  }
  const failed = directory.status === "error" ? directory : installed;
  const failure = failed.status === "error" && <ResourceFailure error={failed.error} retry={failed.reload} />;

  if (selected) {
    const modeTitle = mode === "fleet" ? t("ui.archives.mode.fleet") : t("ui.archives.mode.publications");
    return (
      <div className="archives archive-workspace">
        <header className="topbar" data-tauri-drag-region>
          <h1>{modeTitle}</h1>
          <span className="context" title={t("ui.archives.read_only")}>
            {t("ui.sidebar.archive_title", { name: archiveName(selected.reference.name), store: archiveStore(selected) })}
          </span>
        </header>
        <div className="archive-body">
          <div className="archive-inner">
            {failure}
            <ArchiveBrowser
              key={JSON.stringify([selected.reference, language])}
              source={{ load, connection: selected.reference }}
              mode={mode}
              remove={manage === null ? undefined : async () => {
                await (await manage()).removeWarehouseConnection(selected.reference);
                openArchive(null);
                directory.reload();
              }}
            />
          </div>
        </div>
      </div>
    );
  }

  // An archive chosen in the sidebar is being looked up: wait for it instead of flashing the list.
  if (archive && directory.status === "loading") {
    return <div className="archives archive-landing"><div className="empty" role="status" aria-label={t("ui.archives.loading")}><Spinner size="md" /></div></div>;
  }

  const add = forms && <button ref={addButton} type="button" className="btn primary" onClick={() => setAdding(true)}>
    <Plus size={14} aria-hidden />{t("ui.archives.add")}
  </button>;
  const choices = connections && connections.length > 0 && <div className="conn-grid">
    {connections.map((connection) => <button type="button" className="btn" key={JSON.stringify(connection.reference)}
      onClick={() => openArchive(connection.reference)}>{archiveName(connection.reference.name)} · {archiveStore(connection)}</button>)}
  </div>;
  return (
    <div className="archives archive-landing">
      <header className="topbar" data-tauri-drag-region><h1>{t("ui.archives.title")}</h1></header>
      <WorkspaceWelcome icon={Archive} heading={t("ui.archives.welcome.heading")} description={t("ui.archives.intro")} actions={add}>
        {failure}
        {directory.status === "loading" && <p className="muted" role="status">{t("ui.archives.loading")}</p>}
        {choices && <section aria-label={t("ui.archives.welcome.saved")}><h3>{t("ui.archives.welcome.saved")}</h3>{choices}</section>}
        {connections?.length === 0 && (forms
          ? <dl className="formats archive-formats">
              <div className="format-row"><dt><Database size={15} aria-hidden />{t("ui.archives.form_warehouse")}</dt><dd>{adapterNames(forms.store.choices, language)}</dd></div>
              <div className="format-row"><dt><FolderOpen size={15} aria-hidden />{t("ui.archives.form_originals")}</dt><dd>{adapterNames(forms.recovery.choices, language)}</dd></div>
            </dl>
          : <p className="muted">{t("ui.archives.none")}</p>)}
      </WorkspaceWelcome>
    </div>
  );
}
