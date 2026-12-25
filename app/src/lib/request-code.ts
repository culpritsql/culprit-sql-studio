import type { RequestCode } from "../gen/RequestCode";
import { t } from "./i18n";

/** Why the request has no current statement, and which code it ran. The words are those of the reports. */
export function requestCodeNote({ content, phase }: RequestCode): string {
  const words = [t(`view.request_code.${phase}`)];
  if (content.kind === "batch" && content.text.state === "available") words.push(t("view.request_code.batch"));
  if (content.kind === "module" && content.name) words.push(t("view.request_code.module", { module: content.name }));
  if (content.kind === "module" && !content.name) {
    words.push(t("view.request_code.unnamed_module", { object: content.object.id }));
    if (content.lookup) words.push(t("view.request_code.lookup", { ...content.lookup }));
  }
  return words.join(" ");
}

/** The whole batch, if it was read. */
export function requestCodeText({ content }: RequestCode): string | null {
  return content.kind === "batch" && content.text.state === "available" ? content.text.text : null;
}
