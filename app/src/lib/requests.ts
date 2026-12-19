/** One owner per resource. Superseded requests may finish, but cannot publish into a newer request's state. */
export class LatestRequest {
  private current: symbol | null = null;

  start(): () => boolean {
    const token = Symbol();
    this.current = token;
    return () => this.current === token;
  }

  invalidate(): void {
    this.current = null;
  }
}

/** Share initialization and keep successful resources. A failed attempt can be retried by the next caller. */
export function lazyResource<T>(load: () => Promise<T>): () => Promise<T> {
  let current: Promise<T> | null = null;
  return () => {
    if (!current) {
      const pending = Promise.resolve().then(load);
      current = pending;
      void pending.catch(() => { if (current === pending) current = null; });
    }
    return current;
  };
}

/** A caller may leave a shared load without cancelling it for other readers. */
export async function waitForShared<T>(pending: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return pending;
  signal.throwIfAborted();
  let abort!: () => void;
  const cancelled = new Promise<never>((_, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
  });
  try {
    return await Promise.race([pending, cancelled]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

/** Clear both the timer and its listener when the owner retires. */
export async function abortableDelay(ms: number, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const cancel = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", cancel);
      resolve();
    }, ms);
    signal.addEventListener("abort", cancel, { once: true });
  });
}
