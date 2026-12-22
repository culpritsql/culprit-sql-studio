import { useEffect, useEffectEvent, useMemo, useReducer, useState } from "react";
import { operationError, type ApiError } from "./api";

/** `nativeDetail` is the database's own text. The desktop sends it only when the read says a person asked for it. */
export type Failure = { error: ApiError; nativeDetail?: string };
type Result<T, F = Failure> = { status: "ready"; value: T } | ({ status: "error" } & F);
export type ResourceState<T> = { status: "idle" } | { status: "loading" } | Result<T>;
export type Resource<T> = ResourceState<T> & { reload: () => void };
type Load<K, T> = (key: K, signal: AbortSignal) => Promise<T>;

function readFailure(reason: unknown): Failure {
  const { error, nativeDetail } = operationError(reason);
  return nativeDetail === undefined ? { error } : { error, nativeDetail };
}

/** Retire a read even when the transport cannot interrupt work already in progress. */
export function observeResource<K, T>(key: K, load: Load<K, T>, publish: (result: Result<T>) => void): () => void {
  return observeRead(key, load, readFailure, publish);
}

function observeRead<K, T, F>(
  key: K, load: Load<K, T>, classify: (reason: unknown) => F, publish: (result: Result<T, F>) => void,
): () => void {
  const owner = new AbortController();
  const { signal } = owner;
  async function read() {
    // Let an immediately replaced effect (including StrictMode's probe) retire before dispatch.
    await Promise.resolve();
    if (signal.aborted) return;
    let result: Result<T, F>;
    try {
      result = { status: "ready", value: await load(key, signal) };
    } catch (reason) {
      if (signal.aborted) return;
      result = { status: "error", ...classify(reason) };
    }
    if (!signal.aborted) publish(result);
  }
  void read();
  return () => owner.abort();
}

/** Start immediately, then wait a full interval after each settlement. Retiring also cancels a queued retry. */
export function pollResource<T, E>(options: {
  intervalMs: number;
  load: (first: boolean, signal: AbortSignal) => Promise<T>;
  classify: (reason: unknown, first: boolean) => E;
  publish: (result: Result<T, { error: E }>) => "repeat" | "stop";
}): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout>;
  let retire: () => void;
  const tick = (first: boolean) => {
    retire = observeRead(first, options.load, (reason) => ({ error: options.classify(reason, first) }), (result) => {
      if (options.publish(result) === "repeat" && !stopped) timer = setTimeout(() => tick(false), options.intervalMs);
    });
  };
  tick(true);
  return () => {
    stopped = true;
    retire();
    clearTimeout(timer);
  };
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
