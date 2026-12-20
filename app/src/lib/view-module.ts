import type { ComponentType } from "react";

type ViewExports<Props> = { default: ComponentType<Props> };
export type ViewImport<Props> = () => Promise<ViewExports<Props>>;
type ViewState<Props> =
  | { status: "idle" | "loading" | "unavailable" }
  | { status: "ready"; View: ComponentType<Props> };

/** Module code outlives a screen. Only mounted readers should receive its completion. */
export function viewModule<Props>(load: ViewImport<Props>) {
  const readers = new Set<() => void>();
  let state: ViewState<Props> = { status: "idle" };

  function publish(next: ViewState<Props>) {
    state = next;
    for (const notify of readers) notify();
  }

  async function request() {
    publish({ status: "loading" });
    let imported: ViewExports<Props>;
    try {
      imported = await load();
    } catch {
      publish({ status: "unavailable" });
      return;
    }
    publish({ status: "ready", View: imported.default });
  }

  function preload() {
    if (state.status === "idle") void request();
  }

  function subscribe(notify: () => void) {
    readers.add(notify);
    preload();
    return () => readers.delete(notify);
  }

  function retry() {
    if (state.status === "unavailable") void request();
  }

  return { read: () => state, subscribe, preload, retry };
}
