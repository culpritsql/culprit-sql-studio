import { useSyncExternalStore, type ComponentType, type ReactElement } from "react";
import { t } from "../lib/i18n";
import { viewModule, type ViewImport } from "../lib/view-module";
import { Dialog } from "./ui/Dialog";

export function deferredView<Props extends object>(load: ViewImport<Props>, loading: ComponentType) {
  return deferred(load, loading, (_, retry) => (
    <div className="empty" role="alert">
      <p>{t("ui.app.view_unavailable")}</p>
      {retry}
    </div>
  ));
}

export function deferredPanel<Props extends { onClose: () => void }>(load: ViewImport<Props>, loading?: ComponentType) {
  return deferred(load, loading, ({ onClose }, retry) => (
    <Dialog role="alertdialog" size="sm" title={t("ui.app.view_unavailable")} onClose={onClose} footer={retry} />
  ));
}

/** Publish a ready module immediately. A Suspense fallback can otherwise delay even a local screen change. */
function deferred<Props extends object>(
  load: ViewImport<Props>,
  Loading: ComponentType | undefined,
  unavailable: (props: Props, retry: ReactElement) => ReactElement,
) {
  const source = viewModule(load);

  function DeferredView(props: Props) {
    const state = useSyncExternalStore(source.subscribe, source.read, source.read);
    if (state.status === "ready") return <state.View {...props} />;
    if (state.status === "unavailable") {
      return unavailable(props, <button type="button" className="btn" onClick={source.retry}>{t("ui.common.try_again")}</button>);
    }
    return Loading ? <Loading /> : null;
  }

  return Object.assign(DeferredView, { preload: source.preload });
}
