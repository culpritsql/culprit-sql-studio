import { Archive, Database, FolderOpen, Plus } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { nativeTextPreview } from "../components/NativeObservationFields";
import { ResourceFailure } from "../components/ResourceFailure";
import { WorkspaceWelcome } from "../components/WorkspaceWelcome";
import type { WarehouseConnectionRef } from "../gen/WarehouseConnectionRef";
import { api, isArchiveWeb } from "../lib/api";
import { archiveForms, archiveStoreLabel } from "../lib/archive-connection";
import type { ArchiveLoader, BrowseMode } from "../lib/archive-reads";
import { t, useLanguage } from "../lib/i18n";
import { useResource } from "../lib/use-resource";
import { ArchiveBrowser } from "./archives/ArchiveBrowser";
import { ArchiveConnectionForm } from "./archives/ArchiveConnectionForm";
import "./archives/archives.css";

const text = (value: string) => nativeTextPreview(value, 256);

function adapterNames(entries: readonly { label: string }[], language: string) {
  return new Intl.ListFormat(language, { type: "disjunction" }).format(entries.map(({ label }) => t(label)));
}

function sameConnection(left: WarehouseConnectionRef | null, right: WarehouseConnectionRef) {
  return left?.name === right.name && left.revision === right.revision;
}

export default function Archives({ load = api }: { load?: ArchiveLoader }) {
  const language = useLanguage();
  const webReadOnly = isArchiveWeb();
  const installed = useResource(webReadOnly ? null : load, async (loadClient, signal) => {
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
  const [selection, setSelection] = useState<WarehouseConnectionRef | null>(null);
  const selected = connections?.find(({ reference }) => sameConnection(selection, reference));
  const [mode, setMode] = useState<BrowseMode>(webReadOnly ? "fleet" : "publications");
  const [adding, setAdding] = useState(false);
  const addButton = useRef<HTMLButtonElement>(null);
  const returnToAdd = useRef(false);
  useEffect(() => {
    if (!adding && returnToAdd.current) {
      addButton.current?.focus();
      returnToAdd.current = false;
    }
  }, [adding]);

  if (adding && forms) {
    return (
      <div className="connections archives">
        <div className="connections-inner archive-setup">
          <ArchiveConnectionForm forms={forms} client={load} onCancel={() => {
            returnToAdd.current = true;
            setAdding(false);
          }} onSaved={(saved) => {
            setSelection(saved.reference);
            setAdding(false);
            directory.reload();
          }} />
        </div>
      </div>
    );
  }
  const failed = directory.status === "error" ? directory : installed;
  const failure = failed.status === "error" && <ResourceFailure error={failed.error} retry={failed.reload} />;
  const add = forms && <button ref={addButton} type="button" className="btn primary" onClick={() => setAdding(true)}>
    <Plus size={14} aria-hidden />{t("ui.archives.add")}
  </button>;
  const choices = connections && connections.length > 0 && <div className="conn-grid">
    {connections.map((connection) => <button type="button" className="btn" key={JSON.stringify(connection.reference)}
      aria-pressed={selected === connection} onClick={() => setSelection(connection.reference)}>{text(connection.reference.name)} · {t(archiveStoreLabel(connection.settings.warehouse.kind))}</button>)}
  </div>;
  if (!webReadOnly && !selected) {
    return <div className="archives archive-landing">
      <header className="topbar" data-tauri-drag-region><h1>{t("ui.archives.title")}</h1></header>
      <WorkspaceWelcome icon={Archive} heading={t("ui.archives.welcome.heading")} description={t("ui.archives.intro")} actions={add}>
        {failure}
        {directory.status === "loading" && <p className="muted" role="status">{t("ui.archives.loading")}</p>}
        {choices && <section aria-label={t("ui.archives.welcome.saved")}><h3>{t("ui.archives.welcome.saved")}</h3>{choices}</section>}
        {connections?.length === 0 && forms && <dl className="formats archive-formats">
          <div className="format-row"><dt><Database size={15} aria-hidden />{t("ui.archives.form_warehouse")}</dt><dd>{adapterNames(forms.store.choices, language)}</dd></div>
          <div className="format-row"><dt><FolderOpen size={15} aria-hidden />{t("ui.archives.form_originals")}</dt><dd>{adapterNames(forms.recovery.choices, language)}</dd></div>
        </dl>}
      </WorkspaceWelcome>
    </div>;
  }
  return (
    <div className="connections archives">
      <div className="connections-inner">
        <header className="archive-heading">
          <div><h1><Archive size={22} aria-hidden />{t("ui.archives.title")}</h1><p>{t("ui.archives.intro")}</p></div>
          {add}
        </header>
        {failure}
        {choices}
        {connections?.length === 0 && <p className="muted">{t("ui.archives.none")}</p>}
        {webReadOnly && directory.status === "loading" && <p role="status">{t("ui.archives.loading")}</p>}
        {selected && <ArchiveBrowser
          key={JSON.stringify([selected.reference, language])}
          source={{ load, connection: selected.reference }}
          mode={mode}
          onMode={setMode}
          onRemoved={webReadOnly ? undefined : () => {
            setSelection((current) => sameConnection(current, selected.reference) ? null : current);
            directory.reload();
          }}
        />}
      </div>
    </div>
  );
}
