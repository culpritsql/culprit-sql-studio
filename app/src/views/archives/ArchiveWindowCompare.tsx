import { useMemo } from "react";
import { nativeTextPreview } from "../../components/NativeObservationFields";
import { ResourceFailure } from "../../components/ResourceFailure";
import type { WarehouseWindowComparison } from "../../gen/WarehouseWindowComparison";
import type { WarehouseWindowReport } from "../../gen/WarehouseWindowReport";
import { type ArchiveSource, readFindingsComparison, readWindowComparison } from "../../lib/archive-reads";
import { type compareArchivedFindings, windowComparisonRequest } from "../../lib/archive-window-compare";
import { t } from "../../lib/i18n";
import { useResource } from "../../lib/use-resource";

const text = (value: string) => nativeTextPreview(value, 2000);

export function ArchiveWindowCompare({
  source,
  baseline,
  current,
  onClear,
}: {
  source: ArchiveSource;
  baseline: WarehouseWindowReport;
  current: WarehouseWindowReport;
  onClear: () => void;
}) {
  const request = useMemo(() => windowComparisonRequest(baseline, current), [baseline, current]);
  const comparison = useResource(request, (windows, signal) => readWindowComparison(source, windows, signal));
  const findings = useResource(request, (windows, signal) => readFindingsComparison(source, windows, signal));

  return (
    <section className="operational-card archive-window-compare" aria-label={t("ui.archives.window_compare.title")}>
      <div className="archive-fleet-card-head">
        <h4>{t("ui.archives.window_compare.title")}</h4>
        <span className="muted">
          {t("ui.archives.window_compare.pinned_baseline", {
            from: baseline.request.window.from,
            until: baseline.request.window.until,
          })}
        </span>
        <button type="button" className="btn" onClick={onClear}>
          {t("ui.archives.window_compare.clear_baseline")}
        </button>
      </div>
      {findings.status === "loading" && <p className="muted" role="status">{t("ui.archives.reading")}</p>}
      {findings.status === "error" && <ResourceFailure error={findings.error} retry={findings.reload} />}
      {findings.status === "ready" && <ChangedFindings {...findings.value} />}
      <h5>{t("ui.archives.window_compare.slower_queries")}</h5>
      {comparison.status === "loading" && <p className="muted" role="status">{t("ui.archives.reading")}</p>}
      {comparison.status === "error" && <ResourceFailure error={comparison.error} retry={comparison.reload} />}
      {comparison.status === "ready" && <SlowerQueries comparison={comparison.value} />}
    </section>
  );
}

/** A finding is new or gone only against a window that was read in full. */
export function ChangedFindings({ newFindings, resolvedFindings, uncompared }: ReturnType<typeof compareArchivedFindings>) {
  return (
    <>
      {newFindings && resolvedFindings
        ? <p>{t("ui.archives.window_compare.summary", { added: newFindings.length, resolved: resolvedFindings.length })}</p>
        : <p className="muted">{t("ui.archives.window_compare.partial")}</p>}
      {uncompared > 0 && <p className="muted">{t("ui.archives.window_compare.uncompared", { n: uncompared })}</p>}
      {newFindings && newFindings.length > 0 && (
        <div>
          <h5>{t("ui.archives.window_compare.new_findings")}</h5>
          <ul>
            {newFindings.map((item) => (
              <li key={item.finding.id}>
                <strong>{text(item.finding.title)}</strong> — {text(item.finding.summary)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {resolvedFindings && resolvedFindings.length > 0 && (
        <div>
          <h5>{t("ui.archives.window_compare.resolved_findings")}</h5>
          <ul>
            {resolvedFindings.map((item) => (
              <li key={item.finding.id}>{text(item.finding.title)}</li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
}

/** The server judged each query. Where it compared none, its reasons stand in place of a count. */
export function SlowerQueries({ comparison }: { comparison: WarehouseWindowComparison }) {
  const compared = comparison.populations.flatMap((population) => population.queries ? [population.queries] : []);
  const slower = compared.flat().filter((query) => query.status === "regressed");
  return (
    <>
      {compared.length > 0 && <p>{t("ui.archives.window_compare.slower_count", { slower: slower.length })}</p>}
      {slower.length > 0 && (
        <ul>
          {slower.map((query, index) => (
            <li key={index}>
              <strong>{text(query.headline)}</strong>
              <pre>{text(query.text)}</pre>
            </li>
          ))}
        </ul>
      )}
      {comparison.qualifications.map((qualification) => <p key={qualification} className="muted">{text(qualification)}</p>)}
    </>
  );
}
