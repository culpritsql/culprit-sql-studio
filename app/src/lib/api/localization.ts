import { t } from "../i18n";
import type { Invoke } from "../owned-requests";
import { waitForShared } from "../requests";

export interface LocalizationApi {
  /** Write what the desktop app words (findings, notes, plan insights) in `code`, the language the app is shown in. */
  setLanguage(code: string): Promise<void>;
}

export function desktopLocalization(invoke: Invoke): LocalizationApi {
  return {
    setLanguage: async (code) => {
      if (!await invoke<boolean>("set_language", { code })) throw new Error(t("ui.sidebar.language_unavailable"));
    },
  };
}

/** Each caller observes its own failure. Reads wait for every queued attempt to settle. */
export class LanguageApplications {
  private settled = Promise.resolve();
  private applied = "en";

  constructor(
    private readonly apply: LocalizationApi["setLanguage"],
    private readonly pendingCatalog: () => Promise<void> | undefined = () => undefined,
  ) {}

  get confirmed(): string {
    return this.applied;
  }

  choose(code: string): Promise<void> {
    const attempt = this.settled.then(async () => {
      await this.apply(code);
      this.applied = code;
    });
    this.settled = attempt.catch(() => {});
    return attempt;
  }

  async ready(signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    for (;;) {
      // Publishing a catalog queues its host update. Both can change while a read waits.
      const catalog = this.pendingCatalog();
      const host = this.settled;
      await waitForShared(catalog ?? host, signal);
      signal?.throwIfAborted();
      if (!catalog && host === this.settled && !this.pendingCatalog()) return;
    }
  }
}
