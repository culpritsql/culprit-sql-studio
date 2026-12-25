import type { RequestCode } from "../gen/RequestCode";
import { t } from "./i18n";

/** What the request runs. The server names no statement of it, so the text and the name never stand for one. */
export function requestCodeLabel({ content }: RequestCode): string {
  switch (content.kind) {
    case "batch":
      return t("view.session_census.code.batch");
    case "module":
      return content.name ? t("view.session_census.code.module", { module: content.name })
        : t("view.session_census.code.unnamed_module", { object: content.object.id });
    case "unknown":
      return t("view.session_census.code.unknown");
  }
}

/** The whole batch, if it was read. */
export function requestCodeText({ content }: RequestCode): string | null {
  return content.kind === "batch" && content.text.state === "available" ? content.text.text : null;
}
