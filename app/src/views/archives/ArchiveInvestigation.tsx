import { useState } from "react";
import { EngineBoundary } from "../../components/EngineBoundary";
import { nativeTextPreview } from "../../components/NativeObservationFields";
import { ObservationReadQualifications } from "../../components/ObservationList";
import { ArchiveLookupPanels } from "../../components/ProviderEvidencePanels";
import { ResourceFailure } from "../../components/ResourceFailure";
import { Pager } from "../../components/ui/Pager";
import type { PublishedDatabaseResource } from "../../gen/PublishedDatabaseResource";
import type { WarehouseWindowReport } from "../../gen/WarehouseWindowReport";
import type { WarehouseWindowView } from "../../gen/WarehouseWindowView";
import { type ArtifactSelection, ORIGINALS_PER_READ, selectedOriginals } from "../../lib/archive-artifacts";
import {
  type ArchiveSource, type ArchiveTarget, type BrowsePage, type Investigation, type RangeInputs,
  archiveBounds, investigate, readArtifacts, readWindow,
} from "../../lib/archive-reads";
import { ARCHIVE_WINDOW_PRESETS, archivePresetWindowInputs, archiveUtcInput } from "../../lib/archive-time";
import { WARNINGS_PER_PAGE, nextWindowPage } from "../../lib/archive-window";
import { admitEngine } from "../../lib/engines";
import { t } from "../../lib/i18n";
import { useResource } from "../../lib/use-resource";
import { archiveLookupPanels } from "../engine-panels";
import { ArchiveArtifacts } from "./ArchiveArtifacts";
import { ArchiveIncident } from "./ArchiveIncident";
import { ArchiveRange } from "./ArchiveRange";
import { ArchiveWindow } from "./ArchiveWindow";
import { ArchiveWindowCompare } from "./ArchiveWindowCompare";

type Scope = { source: ArchiveSource; target: ArchiveTarget; page: BrowsePage };

function OriginalEvidence({ resource }: { resource: PublishedDatabaseResource }) {
  const { coverage, native_time } = resource;
  const sources = coverage.kind === "snapshot"
    ? coverage.sources.map(({ source, state }) => ({ source, state }))
    : coverage.kind === "activity"
      ? [{ source: coverage.coverage.source, state: coverage.coverage.state }]
      : [{ source: resource.source_name, state: null }];
  return (
    <>
      <ObservationReadQualifications sources={sources} />
      <details>
        <summary>{t("artifact.ui.evidence")}</summary>
        <p className="muted">{t("ui.archives.original_scope")}</p>
        <p>{native_time.kind === "utc"
          ? t("ui.archives.native_bounds", { from: native_time.from, until: native_time.until })
          : t("ui.archives.native_clock_unknown")}</p>
      </details>
    </>
  );
}

/** Pinned windows belong to the selected resource. Editing either clock retires the
 * active investigation, leaving an explicitly pinned baseline available for comparison. */
export function ArchiveInvestigation({ source, target, page }: Scope) {
  const [range, setRange] = useState(target.range);
  const [around, setAround] = useState(target.around);
  const [invalid, setInvalid] = useState(false);
  const [baseline, setBaseline] = useState<WarehouseWindowReport | null>(null);
  const [request, setRequest] = useState<Investigation | null>(null);
  const result = useResource(request, (query, signal) => investigate(source, target.selector, query, signal));
  const answer = result.status === "ready" ? result.value : null;
  const current = answer?.kind === "window" ? answer.window : null;
  const busy = result.status === "loading";
  const at = archiveUtcInput(around);

  function changeRange(next: RangeInputs | null) {
    setRequest(null);
    setInvalid(!next);
    if (next) setRange(next);
  }

  function browseWindow(view: WarehouseWindowView, page_rows = 1) {
    const window = archiveBounds(range);
    setInvalid(!window);
    setRequest(window ? { kind: "window", query: {
      resource: target.selector, window, as_of: new Date().toISOString(), view, page_rows, after: null,
    } } : null);
  }

  function nextPage() {
    const query = current && nextWindowPage(current);
    if (query) setRequest({ kind: "window", query });
  }

  return (
    <>
      <section className="archive-investigation">
        <h3>{nativeTextPreview(target.databaseName, 256)}</h3>
        {target.rawResource && <OriginalEvidence resource={target.rawResource} />}
        {/* One time picker: the window (typed, or a preset ending at its end) and, for an incident, a moment in it. */}
        <div className="archive-picker" role="group" aria-labelledby="archive-window-title">
          <h4 id="archive-window-title">{t("ui.window.title")}</h4>
          <p className="muted">{t("ui.window.intro")}</p>
          <div className="archive-picker-range">
            <ArchiveRange value={range} onChange={changeRange} />
            <span className="seg archive-presets">
              {ARCHIVE_WINDOW_PRESETS.map((minutes) => {
                const label = minutes === 60 ? "ui.window_picker.short_1h" : minutes === 1440 ? "ui.window_picker.short_24h" : "ui.window_picker.short_7d";
                const anchor = archiveUtcInput(range.until) ? range.until : target.anchorUntil;
                return <button type="button" key={minutes}
                  onClick={() => changeRange(archivePresetWindowInputs(anchor, minutes))}>{t(label)}</button>;
              })}
            </span>
          </div>
          <div className="actions">
            <button type="button" className="btn primary" disabled={busy} onClick={() => browseWindow("published-answers")}>
              {t("ui.window.answers")}
            </button>
            <button type="button" className="btn" disabled={busy} onClick={() => browseWindow("early-warnings", WARNINGS_PER_PAGE)}>
              {t("ui.window.warnings")}
            </button>
            <button type="button" className="btn" disabled={busy} onClick={() => browseWindow("compatible-workload")}>
              {t("ui.window.workload")}
            </button>
            {current && <button type="button" className="btn ghost" onClick={() => setBaseline(current)}>
              {t("ui.archives.window_compare.pin_baseline")}
            </button>}
          </div>
          <div className="archive-picker-around">
            <label className="field">
              {t("ui.archives.around")}
              <input type="datetime-local" value={around} onChange={(event) => {
                setAround(event.target.value);
                setInvalid(false);
                setRequest(null);
              }} />
            </label>
            <button type="button" className="btn" disabled={busy || at == null} onClick={() => {
              if (!at) return;
              setInvalid(false);
              setRequest({ kind: "incident", at });
            }}>{t("ui.archives.investigate")}</button>
          </div>
        </div>
      </section>
      {invalid && <p className="archive-error" role="alert">{t("ui.archives.time_invalid")}</p>}
      {busy && <p className="muted" role="status">{t("ui.archives.reading")}</p>}
      {result.status === "error" && <ResourceFailure error={result.error} retry={result.reload} />}
      {baseline && current && current !== baseline &&
        <ArchiveWindowCompare source={source} baseline={baseline} current={current} onClear={() => setBaseline(null)} />}
      {answer && <ArchiveAnswer source={source} target={target} page={page} answer={answer} onNext={nextPage} />}
    </>
  );
}

type AnswerProps = Scope & { answer: Awaited<ReturnType<typeof investigate>>; onNext: () => void };

/** Artifact identity is scoped to the verified answer. Changing the parent read
 * unmounts this owner before the next answer can be shown. */
function ArchiveAnswer({ source, target, page, answer, onNext }: AnswerProps) {
  const [opened, open] = useState<{ selection: ArtifactSelection; first: number } | null>(null);
  const select = (selection: ArtifactSelection) => open({ selection, first: 0 });
  const artifacts = useResource(opened, ({ selection, first }, signal) => readArtifacts(source, target.selector, selection, first, signal));
  return (
    <>
      {answer.kind === "incident"
        ? <ArchiveIncident value={answer.incident} onArtifacts={select} />
        : <EngineBoundary>
            <ArchiveWindow value={answer.window} onArtifacts={select} />
            <ArchiveLookupPanels
              panels={archiveLookupPanels()}
              report={answer.window}
              fleet={page.mode === "fleet" ? page.fleet.rows.filter((row) => admitEngine(row.engine)) : []}
              publications={page.mode === "publications" ? page.page.resources.filter((row) => admitEngine(row.engine)) : []}
              read={(resource, signal) => readWindow(source,
                { ...answer.window.request, resource, view: "compatible-workload", after: null }, signal)}
            />
            {answer.window.next && <button type="button" className="btn" onClick={onNext}>{t("ui.window.next")}</button>}
          </EngineBoundary>}
      {opened && <Pager first={opened.first} total={selectedOriginals(opened.selection).length} size={ORIGINALS_PER_READ}
        onPage={(first) => open({ ...opened, first })} />}
      {artifacts.status === "loading" && <p role="status">{t("ui.archives.reading")}</p>}
      {artifacts.status === "error" && <ResourceFailure error={artifacts.error} retry={artifacts.reload} />}
      {artifacts.status === "ready" && <ArchiveArtifacts value={artifacts.value} />}
    </>
  );
}
