import { t } from "../i18n";

/** Demo limitations get a localized hint when the desktop offers the full operation. */
export function desktopOnly(message: string): Promise<never> {
  return Promise.reject({ code: "unsupported", message, hint: t("ui.demo_api.desktop_only_hint") });
}

export function unsupported(): Promise<never> {
  return Promise.reject({ code: "unsupported", message: t("ui.demo_api.unsupported"), hint: null });
}

// 1 takes about as long as a server would. The interaction tests ask for 0, so that they don't wait for a pretence.
const pace = Number(import.meta.env.VITE_DEMO_PACE ?? 1);

export function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds * pace));
}
