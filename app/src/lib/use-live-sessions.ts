import { useEffect, useReducer, useRef, useState } from "react";
import type { LiveState } from "../gen/LiveState";
import { api, errorMessage, operationError } from "./api";
import { liveSessionPresentation } from "./live-census";
import { shownConnection } from "./store";
import { usePollClock } from "./use-poll-clock";
import { pollResource } from "./use-resource";

export const LIVE_REFRESH_MS = 2500;
const HISTORY_MS = 5 * 60 * 1000;
const MAX_SAMPLES = Math.ceil(HISTORY_MS / LIVE_REFRESH_MS);

export type Sample = { at: number; active: number; blocked: number };
type LiveFailure = ReturnType<typeof operationError>;
type LiveFrame = {
  state: LiveState | null;
  census: ReturnType<typeof liveSessionPresentation>;
  history: Sample[];
  failure: LiveFailure | null;
};

function append(history: Sample[], { active, blocked }: LiveFrame["census"], at: number): Sample[] {
  const recent = history.filter((sample) => sample.at > at - HISTORY_MS).slice(1 - MAX_SAMPLES);
  return [...recent, { at, active, blocked }];
}

/** A manual resume or explicit return to Sessions authorizes details on just the first read. */
export function liveFailure(reason: unknown, requested: boolean): LiveFailure {
  return requested ? operationError(reason) : { error: errorMessage(reason) };
}

/** The caller keys this hook's component by the saved route so reads and history never cross targets. */
export function useLiveSessions(connection: string, active: boolean) {
  const [frame, setFrame] = useState<LiveFrame>(() => ({
    state: null, census: liveSessionPresentation(null), history: [], failure: null,
  }));
  const { hidden, now } = usePollClock();
  const [paused, setPaused] = useState(false);
  const [revision, refresh] = useReducer((current: number) => current + 1, 0);
  const requested = useRef(false);
  const stopped = paused || hidden || !active;

  const togglePolling = () => {
    requested.current = paused && !hidden && active;
    setPaused(!paused);
  };
  const returningToSessions = () => {
    requested.current = !paused && !hidden;
  };

  useEffect(() => {
    const askedFor = requested.current;
    requested.current = false;
    if (stopped) return;
    return pollResource({
      intervalMs: LIVE_REFRESH_MS,
      load: async (first, signal) => {
        const target = shownConnection(connection);
        return (await api(signal)).live(target, first && askedFor);
      },
      classify: (reason, first) => liveFailure(reason, first && askedFor),
      publish: (result) => {
        if (result.status === "error") {
          setFrame((previous) => ({ ...previous, failure: result.error }));
          return result.error.error.code === "unsupported" ? "stop" : "repeat";
        }
        const state = result.value;
        const census = liveSessionPresentation(state);
        const at = Date.now();
        setFrame((previous) => ({ state, census, failure: null, history: append(previous.history, census, at) }));
        return "repeat";
      },
    });
  }, [connection, stopped, revision]);

  const age = frame.state ? Math.max(0, Math.round((now - Date.parse(frame.state.taken_at)) / 1000)) : null;
  return { ...frame, age, paused, hidden, togglePolling, returningToSessions, refresh };
}
