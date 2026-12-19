import { ResourceFailure } from "../../components/ResourceFailure";
import { api } from "../../lib/api";
import { archiveForms } from "../../lib/archive-connection";
import type { ArchiveManagerLoader } from "../../lib/archive-reads";
import { t } from "../../lib/i18n";
import { loadArchives, openArchive } from "../../lib/store";
import { useResource } from "../../lib/use-resource";
import { ArchiveConnectionForm } from "./ArchiveConnectionForm";
import "./archives.css";

/** "Add archive" on the Connections home: the archive form for the readers this build has; a saved one opens at once. */
export function AddArchive({ onCancel, load = api }: { onCancel: () => void; load?: ArchiveManagerLoader }) {
  const installed = useResource(load, async (loadClient, signal) => {
    const client = await loadClient(signal);
    signal.throwIfAborted();
    return archiveForms(await client.warehouseConnectionKinds());
  });
  if (installed.status === "error") return <ResourceFailure error={installed.error} retry={installed.reload} />;
  if (installed.status !== "ready") return <p className="muted" role="status">{t("ui.archives.loading")}</p>;
  if (!installed.value) return <p className="muted">{t("ui.archives.desktop_only")}</p>;
  return (
    <ArchiveConnectionForm forms={installed.value} client={load} onCancel={onCancel} onSaved={(saved) => {
      void loadArchives();
      openArchive(saved.reference);
    }} />
  );
}
