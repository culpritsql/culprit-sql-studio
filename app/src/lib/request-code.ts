import type { NameLookup } from "../gen/NameLookup";
import type { RequestCode } from "../gen/RequestCode";
import { t } from "./i18n";

/** Which code the request ran, and if it has no current statement, why. The words are those of the reports. */
export function requestCodeNote({ content, phase }: RequestCode): string {
  const words = phase === "running" ? [] : [t(`view.request_code.${phase}`)];
  if (content.kind === "batch" && content.text.state === "available") words.push(t("view.request_code.batch"));
  if (content.kind === "module" && content.name) words.push(t("view.request_code.module", { module: content.name }));
  if (content.kind === "module" && !content.name) {
    words.push(t("view.request_code.unnamed_module", { object: content.object.id }));
    if (content.lookup) words.push(howToFindTheName(content.lookup));
  }
  return words.join(" ");
}

/** Follows a sentence that says whose name is missing. */
export function howToFindTheName(lookup: NameLookup): string {
  return t("view.request_code.lookup", { ...lookup });
}

/** The server named the statement, and the code is only the procedure around it. */
export function surroundsStatement({ phase }: RequestCode): boolean {
  return phase === "running";
}

/** The batch, if it was read. */
export function requestCodeText({ content }: RequestCode): string | null {
  return content.kind === "batch" && content.text.state === "available" ? content.text.text : null;
}

/** Whether that is only its beginning. */
export function requestCodeIsCut({ content }: RequestCode): boolean {
  return content.kind === "batch" && content.text.state === "available" && content.text.is_cut === true;
}
