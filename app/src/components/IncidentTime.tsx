import type { IncidentHistoryEntry } from "../gen/IncidentHistoryEntry";
import type { Moments } from "../gen/Moments";
import { key, t } from "../lib/i18n";
import { TimedText, When } from "./ui/When";

/**
 * When an incident was, for a list. What was over at once tells its own time, however late Culprit read of it. Everything
 * that lasts has the first time that Culprit saw it.
 */
export function IncidentTime({ entry }: { entry: Pick<IncidentHistoryEntry, "moments" | "first_seen_at"> }) {
  return entry.moments ? <Happened moments={entry.moments} /> : <When at={entry.first_seen_at} />;
}

/**
 * The last time, and how often. A server that doesn't name its time zone can only tell its own time, and one that only
 * counts has the times of the two reads around it.
 */
export function Happened({ moments: { times, last: { at } } }: { moments: Moments }) {
  if (at == null) return <span>{t("incident.moment.listed_undated", { times })}</span>;
  if (at.clock === "utc") {
    return <TimedText message={key("incident.moment.listed")} times={{ at: at.time }} args={{ clock: "utc", times }} />;
  }
  if (at.clock === "between") {
    return <TimedText message={key("incident.moment.counted_listed")} times={at.time} args={{ times }} />;
  }
  return <span>{t("incident.moment.listed", { clock: "server", times, at: at.time })}</span>;
}
