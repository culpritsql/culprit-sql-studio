import { t } from "../i18n";

/** Demo limitations get a localized hint when the desktop offers the full operation. */
export function desktopOnly(message: string): Promise<never> {
  return Promise.reject({ code: "unsupported", message, hint: t("ui.demo_api.desktop_only_hint") });
}

export function unsupported(): Promise<never> {
  return Promise.reject({ code: "unsupported", message: t("ui.demo_api.unsupported"), hint: null });
}

export function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
