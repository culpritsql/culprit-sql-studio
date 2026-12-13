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
import { t } from "../../lib/i18n";
import { useResource } from "../../lib/use-resource";
import { ArchiveFleet } from "./ArchiveFleet";
import { ArchiveInvestigation } from "./ArchiveInvestigation";
import { ArchiveRange } from "./ArchiveRange";

const text = (value: string) => nativeTextPreview(value, 256);

type BrowserProps = {
  source: ArchiveSource;
  mode: BrowseMode;
  onMode: (mode: BrowseMode) => void;
  onRemoved?: () => void;
};

/** Mounted for one saved revision and language. An edited range is a draft until
 * refresh, so it cannot retain the previous page, target or comparison. */
export function ArchiveBrowser({ source, mode, onMode, onRemoved }: BrowserProps) {
  const [range, setRange] = useState<RangeInputs>(EMPTY_RANGE);
  const [request, setRequest] = useState<BrowseRequest | null>(() => browseRequest(mode, EMPTY_RANGE));
  const [invalid, setInvalid] = useState(false);
  const [target, setTarget] = useState<ArchiveTarget | null>(null);
  const result = useResource(request, (selection, signal) => readBrowse(source, selection, signal));
  const page = result.status === "ready" ? result.value : null;
  const busy = result.status === "loading";

  function refresh(nextMode: BrowseMode) {
    const next = browseRequest(nextMode, range);
    onMode(nextMode);
    setInvalid(!next);
    setTarget(null);
    setRequest(next);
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
    <section>
      <h2>{text(source.connection.name)}</h2>
      <p className="muted">{t("ui.archives.read_only")}</p>
      <div className="actions">
        <span className="seg" role="group" aria-label={t("ui.archives.title")}>
          <button type="button" className={mode === "fleet" ? "on" : ""} aria-pressed={mode === "fleet"}
            onClick={() => refresh("fleet")}>{t("ui.archives.mode.fleet")}</button>
          <button type="button" className={mode === "publications" ? "on" : ""} aria-pressed={mode === "publications"}
            onClick={() => refresh("publications")}>{t("ui.archives.mode.publications")}</button>
        </span>
        {mode === "fleet" && target && <button type="button" className="btn"
          onClick={() => setTarget(null)}>{t("ui.archives.fleet.back_to_fleet")}</button>}
      </div>
      <ArchiveRange value={range} onChange={edit} acquisition />
      <div className="actions">
        <button type="button" className="btn" onClick={() => refresh(mode)} disabled={busy}>
          {t("ui.common.refresh")}
        </button>
        {onRemoved && <RemoveConnection source={source} disabled={busy} onRemoved={onRemoved} />}
      </div>
      {busy && <p role="status">{t("ui.archives.reading")}</p>}
      {invalid && <p role="alert">{t("ui.archives.time_invalid")}</p>}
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
      <p className="muted">{t("ui.archives.as_of", { at: page.as_of })}</p>
      {!page.discovery_complete && <p role="status">{t("ui.archives.partial")}</p>}
      {page.resources.length === 0 && <p>{t("ui.archives.no_resources")}</p>}
      <div className="conn-grid">
        {page.resources.map((original) => (
          <button type="button" className="btn" key={JSON.stringify(original.position)}
            onClick={() => select(publicationTarget(original))}>
            {text(original.database_name)} · {text(original.source_name)}
            <br />
            {t("ui.archives.original_bounds", { from: original.collected_from, until: original.collected_until })}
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
    return <button type="button" className="btn" onClick={() => setRemoval({ status: "confirm" })} disabled={busy}>
      {t("ui.common.remove")}
    </button>;
  }
  return (
    <div>
      <p>{t("ui.archives.remove_confirm")}</p>
      {removal.status === "error" && <p role="alert">{text(removal.message)}</p>}
      <button type="button" className="btn" onClick={remove} disabled={busy}>{t("ui.common.remove")}</button>
      <button type="button" className="btn" onClick={() => setRemoval({ status: "idle" })} disabled={busy}>
        {t("ui.common.cancel")}
      </button>
    </div>
  );
}
