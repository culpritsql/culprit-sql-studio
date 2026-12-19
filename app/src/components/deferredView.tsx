import { use, useState, type ComponentType } from "react";
import { t } from "../lib/i18n";

/** Share a pending import across renders. Only a failed import offers retry, so render errors keep their own boundaries. */
export function deferredView<Props extends object>(load: () => Promise<{ default: ComponentType<Props> }>) {
  let shared: Promise<ComponentType<Props> | null> | undefined;
  function request() {
    shared ??= load().then((module) => module.default, () => null);
    return shared;
  }

  return function DeferredView(props: Props) {
    const [attempt, setAttempt] = useState(request);
    const View = use(attempt);
    if (View) return <View {...props} />;

    function retry() {
      if (shared === attempt) shared = undefined;
      setAttempt(request());
    }
    return (
      <div className="empty" role="alert">
        <p>{t("ui.app.view_unavailable")}</p>
        <button type="button" className="btn" onClick={retry}>{t("ui.common.try_again")}</button>
      </div>
    );
  };
}
