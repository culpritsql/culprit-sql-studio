import { useEffect, useEffectEvent, useMemo, useReducer, useState } from "react";
import { errorMessage, type ApiError } from "./api";

type Result<T> = { status: "ready"; value: T } | { status: "error"; error: ApiError };
export type ResourceState<T> = { status: "idle" } | { status: "loading" } | Result<T>;
export type Resource<T> = ResourceState<T> & { reload: () => void };
type Load<K, T> = (key: K, signal: AbortSignal) => Promise<T>;

/** Retire a read even when the transport cannot interrupt work already in progress. */
export function observeResource<K, T>(key: K, load: Load<K, T>, publish: (result: Result<T>) => void): () => void {
  const owner = new AbortController();
  const { signal } = owner;
  async function read() {
    // Let an immediately replaced effect (including StrictMode's probe) retire before dispatch.
    await Promise.resolve();
    if (signal.aborted) return;
    let result: Result<T>;
    try {
      result = { status: "ready", value: await load(key, signal) };
    } catch (reason) {
      if (signal.aborted) return;
      result = { status: "error", error: errorMessage(reason) };
    }
    if (!signal.aborted) publish(result);
  }
  void read();
  return () => owner.abort();
}

/**
 * Use a stable key containing every input that changes the answer, including language.
 * A null key disables the read. A new key or reload hides old results in that same render.
 */
export function useResource<K, T>(key: K | null, load: Load<K, T>): Resource<T> {
  const [revision, reload] = useReducer((current: number) => current + 1, 0);
  const request = useMemo(() => ({ key, revision }), [key, revision]);
  const read = useEffectEvent(load);
  const [completed, setCompleted] = useState<{ request: typeof request; result: Result<T> }>();
  useEffect(() => {
    setCompleted(undefined);
    if (request.key === null) return;
    return observeResource(request.key, read, (result) => setCompleted({ request, result }));
  }, [request]);
  if (key === null) return { status: "idle", reload };
  if (completed?.request !== request) return { status: "loading", reload };
  return { ...completed.result, reload };
}
