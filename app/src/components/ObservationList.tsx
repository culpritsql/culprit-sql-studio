import type { ReactNode } from "react";
import type { SourceOutcome } from "../gen/SourceOutcome";
import { t } from "../lib/i18n";
import { type ReadSource, readQualification, readReason } from "../lib/source-coverage";
import { AboutData } from "./AboutData";
import { CoverageTag, EvidencePanel } from "./EvidencePanel";
import { Pager, usePage } from "./ui/Pager";

type ObservationReport<Entry> = {
  title: string;
  summary: string;
  limitations: string[];
  entries: Entry[];
} & ({ source_state: SourceOutcome["state"] | null; source_reason: string | null } | { sources: ReadSource[] });

/**
 * A list of observations from one source, as an evidence panel: the lead sentence, any extra content, the entries a
 * page at a time, then where they came from (source, scope, period) and what they can't tell, in "About this data".
 *
 * `collapseEntries` folds the panel to its header row, for the long pages that list many sources.
 */
export function ObservationList<Entry>({ source, time, report, scope, renderEntry, collapseEntries = false, entriesLabel, children }: {
  source?: string;
  time?: ReactNode;
  report: ObservationReport<Entry>;
  scope?: string;
  renderEntry: (entry: Entry, index: number) => ReactNode;
  collapseEntries?: boolean;
  /** Names the entries when the panel holds more than them (another list or section beside); the title names a lone list. */
  entriesLabel?: string;
  children?: ReactNode;
}) {
  const page = usePage(report.entries);
  const sources = "sources" in report ? report.sources : [{ source: source ?? report.title, state: report.source_state, reason: report.source_reason == null ? null : { text: report.source_reason } }];
  return (
    <EvidencePanel
      title={report.title}
      tag={<CoverageTag sources={sources} />}
      count={report.entries.length}
      lede={report.summary}
      layout={collapseEntries ? "folded" : "open"}
    >
      {report.summary && <p className="evidence-summary">{report.summary}</p>}
      {children}
      {report.entries.length > 0 && (
        <>
          {entriesLabel && children && <h4 className="evidence-entries-label">{entriesLabel}</h4>}
          <div className="operational-grid observation-grid">
            {page.shown.map((entry, index) => renderEntry(entry, page.first + index))}
          </div>
          <Pager {...page.pager} />
        </>
      )}
      <AboutData sources={sources} limitations={report.limitations}>
        {source && <p>{source}{scope && <> · {scope}</>}</p>}
        {time != null && <p>{time}</p>}
      </AboutData>
    </EvidencePanel>
  );
}

/** A failed acquisition remains visible even when it cannot admit a typed native wrapper. */
export function observationReadIssue(source: string, sources: SourceOutcome[], requested = false): SourceOutcome | undefined {
  const outcome = sources.find((outcome) => outcome.source === source);
  if (!outcome) {
    return requested ? { source, state: "unavailable", reason: { text: t("ui.observation_list.source_unknown") } } : undefined;
  }
  return (
    outcome.state === "partial" || outcome.state === "unavailable" || (requested && outcome.state === "not-applicable")
  ) ? outcome : undefined;
}

/** A source that couldn't be read: one folded row with its state, the reason in "About this data". */
export function ObservationSourceIssue(props: { title: string } & ({ source: SourceOutcome } | { sources: SourceOutcome[] })) {
  const sources = "sources" in props ? props.sources : [props.source];
  return (
    <EvidencePanel title={props.title} tag={<CoverageTag sources={sources} />} layout="folded">
      <AboutData sources={sources} showUnknown />
    </EvidencePanel>
  );
}

/** Explanation admission is separate from the original source's collection outcome. */
export function ObservationExplanationIssue({ title, reason }: { title: string; reason: string }) {
  return (
    <EvidencePanel title={title} tag={<span className="tag">{t("ui.dashboard.status.unavailable")}</span>} layout="folded">
      <p className="evidence-summary muted">{reason}</p>
    </EvidencePanel>
  );
}

/** Each source's read state, as lines, for evidence shown outside a panel. */
export function ObservationReadQualifications({ sources }: { sources: ReadSource[] }) {
  return sources.map((source) => {
    const qualification = readQualification(source.state);
    return qualification && <p className="muted" key={source.source}>{sources.length > 1 && <>{source.source} · </>}{qualification}</p>;
  });
}

/** Each source's reason for falling short, as lines, for evidence shown outside a panel. */
export function ObservationReadReasons({ sources, showUnknown = false }: { sources: ReadSource[]; showUnknown?: boolean }) {
  return sources.map((source) => {
    const reason = readReason(source, showUnknown);
    return reason && <p className="muted" key={source.source}>{sources.length > 1 && <>{source.source} · </>}{reason}</p>;
  });
}
