import type { ClosedSources } from "../gen/ClosedSources";
import { t } from "./i18n";

/** What the login may not read: the right that it lacks once, and everything that is missing without it. */
export function closedWords({ right, sources }: ClosedSources, language: string): string {
  const list = (type: Intl.ListFormatType, entries: string[]) => new Intl.ListFormat(language, { type }).format(entries);
  const reads = list("conjunction", sources.map((source) => source.reads.text));
  return right.kind === "named"
    ? t("model.source.closed", { right: list("disjunction", right.rights), reads })
    : t("model.source.closed_unknown", { reads });
}
