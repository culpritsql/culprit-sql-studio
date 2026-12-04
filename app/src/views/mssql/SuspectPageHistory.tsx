import type { LocalizedText } from "../../gen/LocalizedText";
import type { SourceState } from "../../gen/SourceState";
import { digits } from "../../lib/format";
import { t } from "../../lib/i18n";
import { NativeValue } from "../../components/NativeObservationFields";
import { ObservationSourceIssue } from "../../components/ObservationList";

export interface PublicSection {
  header: {
    id: string;
    title: LocalizedText;
    sources: { source: string; state: SourceState | null }[];
    unavailable_reasons: { source: string; message: LocalizedText }[];
    limitations: LocalizedText[];
  };
  body: {
    summary: LocalizedText | null;
    values: { key: string; label: LocalizedText; cell: { kind: "text"; text: LocalizedText } | { kind: "number"; value: number | null } }[];
  };
}

/** The owner supplies the exact counts, clocks and source qualification. */
export function SuspectPageHistory({ report }: { report: PublicSection }) {
  const { header, body } = report;
  const title = header.title.text;
  const issue = header.sources.find(source => source.state != null && source.state !== "collected");
  const reason = header.unavailable_reasons.find(item => item.source === issue?.source)?.message ?? null;
  const value = (key: string) => {
    const cell = body.values.find(entry => entry.key === key)?.cell;
    return cell?.kind === "text" ? cell.text.text : null;
  };
  const from = value("observed_from");
  const until = value("observed_until");
  return <section className="operational-health observation-list" aria-label={title}>
    <h3>{title}</h3>
    <p>{body.summary?.text}</p>
    {issue?.state && <ObservationSourceIssue title={title} source={{ source: title, state: issue.state, reason }} />}
    <details>
      <summary>{t("view.suspect_pages.details")}</summary>
      {from != null && until != null && <p>{t("ui.memory_failures.read_between", { from, until })}</p>}
      <dl>
        {body.values.filter(entry => entry.key !== "observed_from" && entry.key !== "observed_until").map(entry => {
          const text = value(entry.key);
          const count = entry.key === "retained_rows" || entry.key === "active_rows";
          return <NativeValue key={entry.key} label={entry.label.text} value={count && text != null ? digits(text) : text} />;
        })}
      </dl>
      {header.limitations.map(limitation => <p className="muted" key={limitation.text}>{limitation.text}</p>)}
    </details>
  </section>;
}
