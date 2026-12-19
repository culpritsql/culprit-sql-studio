import { use, useState, type ComponentType, type ReactElement } from "react";
import { t } from "../lib/i18n";
import { Dialog } from "./ui/Dialog";

type Load<Props> = () => Promise<{ default: ComponentType<Props> }>;

export function deferredView<Props extends object>(load: Load<Props>) {
  return deferred(load, (_, retry) => (
    <div className="empty" role="alert">
      <p>{t("ui.app.view_unavailable")}</p>
      {retry}
    </div>
  ));
}

export function deferredPanel<Props extends { onClose: () => void }>(load: Load<Props>) {
  return deferred(load, ({ onClose }, retry) => (
    <Dialog role="alertdialog" size="sm" title={t("ui.app.view_unavailable")} onClose={onClose} footer={retry} />
  ));
}

/** Share a pending import across renders. Only a failed import offers retry, so render errors keep their own boundaries. */
function deferred<Props extends object>(load: Load<Props>, unavailable: (props: Props, retry: ReactElement) => ReactElement) {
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
    return unavailable(props, <button type="button" className="btn" onClick={retry}>{t("ui.common.try_again")}</button>);
  };
}
