import { useState } from "react";
import { EngineRefusal } from "../../components/EngineBoundary";
import { nativeTextPreview } from "../../components/NativeObservationFields";
import { ResourceFailure } from "../../components/ResourceFailure";
import type { PublishedResources } from "../../gen/PublishedResources";
import { errorMessage } from "../../lib/api";
import {
  type ArchiveSource, type ArchiveTarget, type BrowseMode, type BrowseRequest, type RangeInputs,
  EMPTY_RANGE, browseRequest, fleetTarget, nextBrowsePage, publicationTarget, readBrowse,
} from "../../lib/archive-reads";
import { admitEngine } from "../../lib/engines";
import { key, t } from "../../lib/i18n";
import { useResource } from "../../lib/use-resource";
import { ArchiveFleet } from "./ArchiveFleet";
import { ArchiveInvestigation } from "./ArchiveInvestigation";
import { ArchiveRange } from "./ArchiveRange";
import { TimedText, When } from "../../components/ui/When";

const text = (value: string) => nativeTextPreview(value, 256);

type BrowserProps = {
  source: ArchiveSource;
  /** Chosen in the sidebar; a change reads the same range in the other mode. */
  mode: BrowseMode;
  onRemoved?: () => void;
};

/** Mounted for one saved revision and language. An edited range is a draft until
 * refresh, so it cannot retain the previous page, target or comparison. */
export function ArchiveBrowser({ source, mode, onRemoved }: BrowserProps) {
  const [range, setRange] = useState<RangeInputs>(EMPTY_RANGE);
  const [request, setRequest] = useState<BrowseRequest | null>(() => browseRequest(mode, EMPTY_RANGE));
  const [shownMode, setShownMode] = useState(mode);
  const [invalid, setInvalid] = useState(false);
  const [target, setTarget] = useState<ArchiveTarget | null>(null);
  const result = useResource(request, (selection, signal) => readBrowse(source, selection, signal));
  const page = result.status === "ready" ? result.value : null;
  const busy = result.status === "loading";

  function refresh(nextMode: BrowseMode) {
    const next = browseRequest(nextMode, range);
    setInvalid(!next);
    setTarget(null);
    setRequest(next);
  }

  // The sidebar switched modes: read the current range in the new one.
  if (shownMode !== mode) {
    setShownMode(mode);
    refresh(mode);
  }

  function edit(next: RangeInputs) {
    setRange(next);
    setInvalid(false);
    setTarget(null);
    setRequest(null);
  }

  function nextPage() {
    const next = page && nextBrowsePage(page);
    if (!next) return;
    setTarget(null);
    setRequest(next);
  }

  return (
    <section className="archive-browser" aria-label={text(source.connection.name)}>
      <div className="archive-toolbar">
        <ArchiveRange value={range} onChange={edit} acquisition />
        <div className="actions">
          <button type="button" className="btn primary" onClick={() => refresh(mode)} disabled={busy}>
            {t("ui.common.refresh")}
          </button>
          {mode === "fleet" && target && <button type="button" className="btn"
            onClick={() => setTarget(null)}>{t("ui.archives.fleet.back_to_fleet")}</button>}
          {onRemoved && <RemoveConnection source={source} disabled={busy} onRemoved={onRemoved} />}
        </div>
      </div>
      {busy && <p className="muted" role="status">{t("ui.archives.reading")}</p>}
      {invalid && <p className="archive-error" role="alert">{t("ui.archives.time_invalid")}</p>}
      {result.status === "error" && <ResourceFailure error={result.error} retry={result.reload} />}
      {page?.mode === "fleet" && <ArchiveFleet
        report={page.fleet} selectedResourceId={target?.resourceId ?? null} busy={busy}
        onSelect={(row) => setTarget(fleetTarget(row))} onNext={nextPage}
      />}
      {page?.mode === "publications" && <Publications page={page.page} select={setTarget} onNext={nextPage} />}
      {page && target && (admitEngine(target.engine)
        ? <ArchiveInvestigation key={JSON.stringify([target.selector, target.resourceId, target.rawResource?.position])}
            source={source} target={target} page={page} />
        : <EngineRefusal engine={target.engine} />)}
    </section>
  );
}

function Publications({ page, select, onNext }: {
  page: PublishedResources;
  select: (target: ArchiveTarget) => void;
  onNext: () => void;
}) {
  return (
    <>
      <p className="muted"><TimedText message={key("ui.archives.as_of")} times={{ at: page.as_of }} /></p>
      {!page.discovery_complete && <p className="muted" role="status">{t("ui.archives.partial")}</p>}
      {page.resources.length === 0 && <p>{t("ui.archives.no_resources")}</p>}
      <div className="conn-grid archive-resources">
        {page.resources.map((original) => (
          <button type="button" className="btn archive-resource" key={JSON.stringify(original.position)}
            onClick={() => select(publicationTarget(original))}>
            <span className="archive-resource-name">{text(original.database_name)} · {text(original.source_name)}</span>
            <When at={original.collected_until} className="archive-resource-meta" />
          </button>
        ))}
      </div>
      {page.next && <button type="button" className="btn" onClick={onNext}>{t("ui.common.next")}</button>}
    </>
  );
}

type Removal = { status: "idle" | "confirm" | "pending" } | { status: "error"; message: string };

function RemoveConnection({ source, disabled, onRemoved }: {
  source: ArchiveSource;
  disabled: boolean;
  onRemoved: () => void;
}) {
  const [removal, setRemoval] = useState<Removal>({ status: "idle" });
  const busy = disabled || removal.status === "pending";
  async function remove() {
    if (busy) return;
    setRemoval({ status: "pending" });
    try {
      await (await source.load()).removeWarehouseConnection(source.connection);
      onRemoved();
    } catch (failure) {
      setRemoval({ status: "error", message: errorMessage(failure).message });
    }
  }
  if (removal.status === "idle") {
    return <button type="button" className="btn ghost archive-remove" onClick={() => setRemoval({ status: "confirm" })} disabled={busy}>
      {t("ui.common.remove")}
    </button>;
  }
  return (
    <div className="archive-remove-confirm" role="group" aria-label={t("ui.common.remove")}>
      <p>{t("ui.archives.remove_confirm")}</p>
      {removal.status === "error" && <p className="archive-error" role="alert">{text(removal.message)}</p>}
      <div className="actions">
        <button type="button" className="btn danger" onClick={remove} disabled={busy}>{t("ui.common.remove")}</button>
        <button type="button" className="btn" onClick={() => setRemoval({ status: "idle" })} disabled={busy}>
          {t("ui.common.cancel")}
        </button>
      </div>
    </div>
  );
}
