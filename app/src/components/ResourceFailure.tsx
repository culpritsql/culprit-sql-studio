import type { ApiError } from "../lib/api";
import { t } from "../lib/i18n";

/** An optional read can fail while neighboring evidence remains useful. */
export function ResourceFailure({ error, retry }: { error: ApiError | null; retry: () => void }) {
  if (!error) return null;
  return (
    <div role="alert" className="trend-note">
      {error.message} {error.hint && <span className="muted">{error.hint} </span>}
      <button type="button" className="link-button" onClick={retry}>{t("ui.common.try_again")}</button>
    </div>
  );
}
