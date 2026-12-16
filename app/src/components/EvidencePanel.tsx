import type { ReactNode } from "react";
import { digits } from "../lib/format";
import { firstShortfall, type ReadSource, readQualification } from "../lib/source-coverage";
import "./evidence-panel.css";

/**
 * One source of evidence: a header row (title, a coverage tag, how many entries) over its body. `open` shows the
 * body; `folded` keeps it behind the header, with the lead sentence beside the title, for pages listing many sources.
 */
export function EvidencePanel({ title, tag, count, lede, layout, children }: {
  title: string;
  tag?: ReactNode;
  count?: number;
  /** The panel's lead sentence, shown beside the title while folded. */
  lede?: string;
  layout: "open" | "folded";
  children: ReactNode;
}) {
  const head = (
    <>
      <h3 className="evidence-title">{title}</h3>
      {tag}
      {count != null && count > 0 && <span className="evidence-count">{digits(String(count))}</span>}
    </>
  );
  return (
    <section className="evidence-panel observation-list" aria-label={title}>
      {layout === "open" ? (
        <>
          <div className="evidence-head">{head}</div>
          <div className="evidence-body">{children}</div>
        </>
      ) : (
        <details className="evidence">
          <summary className="evidence-head">
            {head}
            {lede && <span className="evidence-lede">{lede}</span>}
          </summary>
          <div className="evidence-body">{children}</div>
        </details>
      )}
    </section>
  );
}

/** The first read that fell short, as a tag; nothing when every source was read in full. */
export function CoverageTag({ sources }: { sources: ReadSource[] }) {
  const state = firstShortfall(sources);
  const text = state === undefined ? null : readQualification(state);
  return text ? <span className={state === "partial" ? "tag medium" : "tag"}>{text}</span> : null;
}
