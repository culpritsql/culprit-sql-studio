import type { Engine } from "../gen/Engine";
import { admitEngine, ENGINES } from "./engines";

export type EngineAdapters<T> = Readonly<Partial<Record<Engine, T>>>;

/** A generated engine profile may have no adapter for a particular view. */
export function adapterFor<T>(adapters: EngineAdapters<T>, engine: Engine): T | undefined {
  return admitEngine(engine) && Object.hasOwn(adapters, engine) ? adapters[engine] : undefined;
}

/** Read the roster at the time of use. Its order also governs mixed-engine evidence. */
export function* admittedAdapters<T>(adapters: EngineAdapters<T>) {
  for (const engine of ENGINES) {
    const adapter = adapterFor(adapters, engine);
    if (adapter !== undefined) yield adapter;
  }
}

export function firstAvailable<T, R>(adapters: EngineAdapters<T>, read: (adapter: T) => R | null | undefined): R | null {
  for (const adapter of admittedAdapters(adapters)) {
    const value = read(adapter);
    if (value != null) return value;
  }
  return null;
}
