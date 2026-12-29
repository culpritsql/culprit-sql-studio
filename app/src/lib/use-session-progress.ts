import { useEffect, useState } from "react";
import { api, errorMessage, type ApiError } from "./api";
import { t } from "./i18n";
import { ProgressPlanCache, type QueryProgress } from "./query-progress";
import { shownConnection } from "./store";
import { usePollClock } from "./use-poll-clock";
import { pollResource } from "./use-resource";

export const PROGRESS_REFRESH_MS = 1000;
const FRESHNESS_MS = 250;

type Load =
  | { status: "loading" }
  | { status: "ready"; progress: QueryProgress; updatedAt: number }
  | { status: "error"; error: ApiError };

/** A mounted session owns its polling and plan cache. Pausing retains the last accepted observation. */
export function useSessionProgress(connection: string, session: string) {
  const [load, setLoad] = useState<Load>({ status: "loading" });
  const [paused, setPaused] = useState(false);
  const [plans] = useState(() => new ProgressPlanCache());
  const { hidden, now } = usePollClock(FRESHNESS_MS);
  useEffect(() => {
    if (paused || hidden) return;
    return pollResource({
      intervalMs: PROGRESS_REFRESH_MS,
      load: async (_, signal) => {
        const target = shownConnection(connection);
        const client = await api(signal);
        const read = plans.beginRead();
        const next = await client.queryProgress(target, session, read.withPlan);
        if (next.session !== session) throw { code: "integrity", message: t("ui.query_progress.unavailable"), hint: null };
        return { next, read };
      },
      classify: errorMessage,
      publish: (result) => {
        if (result.status === "error") {
          plans.unavailable();
          setLoad(result);
          return "repeat";
        }
        const { next, read } = result.value;
        setLoad({ status: "ready", progress: plans.accept(next, read), updatedAt: Date.now() });
        return next.running === false ? "stop" : "repeat";
      },
    });
  }, [connection, session, paused, hidden, plans]);

  const age = load.status === "ready" ? Math.max(0, now - load.updatedAt) / 1000 : null;
  return { load, paused, visible: !hidden, age, toggle: () => setPaused((value) => !value) };
}
