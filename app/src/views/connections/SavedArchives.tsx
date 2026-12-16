import { ChevronRight } from "lucide-react";
import { archiveName, archiveStore } from "../../components/archive-names";
import { ArchiveMark } from "../../components/ArchiveMark";
import { t } from "../../lib/i18n";
import { openArchive, useStore } from "../../lib/store";

/** The saved archives, under the connections: each opens as its own read-only workspace. */
export function SavedArchives() {
  const archives = useStore((s) => s.archives);
  if (!archives || archives.length === 0) return null;
  return (
    <section className="conn-archives" aria-labelledby="conn-archives-title">
      <div className="eyebrow conn-env-label" id="conn-archives-title">{t("ui.archives.title")}</div>
      <div className="conn-archives-list">
        {archives.map((archive) => (
          <button type="button" key={JSON.stringify(archive.reference)} className="conn-archive" onClick={() => openArchive(archive.reference)}>
            <ArchiveMark size="md" />
            <span className="conn-archive-text">
              <b>{archiveName(archive.reference.name)}</b>
              <span>{archiveStore(archive)}</span>
            </span>
            <ChevronRight size={14} aria-hidden />
          </button>
        ))}
      </div>
    </section>
  );
}
