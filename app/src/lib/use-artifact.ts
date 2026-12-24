import { useEffect, useRef, useState } from "react";
import { errorMessage } from "./api";

/** One file the user picks at a time: a new choice or leaving the screen cancels the one before. */
export function useArtifact<T>(open: (signal: AbortSignal) => Promise<T | null>) {
  const pending = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [artifact, setArtifact] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  function cancel() {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
  }
  async function select() {
    cancel();
    const owner = new AbortController();
    pending.current = owner;
    setBusy(true);
    setArtifact(null);
    setError(null);
    try {
      const selected = await open(owner.signal);
      if (!owner.signal.aborted) setArtifact(selected);
    } catch (failure) {
      if (!owner.signal.aborted) setError(errorMessage(failure).message);
    } finally {
      if (pending.current === owner) {
        pending.current = null;
        setBusy(false);
      }
    }
  }
  return { artifact, busy, error, select, cancel };
}
