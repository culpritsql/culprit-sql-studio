import type { DerivedCase } from "../gen/DerivedCase";
import { caseInShort } from "../lib/case-words";
import { t } from "../lib/i18n";

/** The answer beside a view that shows the sessions or the statement itself. */
export function WhoIsResponsible({ answer }: { answer: DerivedCase | undefined }) {
  const sentences = answer ? caseInShort(answer) : [];
  if (sentences.length === 0) return null;
  return (
    <section aria-label={t("ui.responsible.title")}>
      <h4>{t("ui.responsible.title")}</h4>
      <ul>{sentences.map((sentence, index) => <li className="selectable" key={index}>{sentence}</li>)}</ul>
    </section>
  );
}
