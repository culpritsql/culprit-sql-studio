import { useEffect, useState } from "react";

/** Visibility and freshness advance together. Hidden views have no ticking clock. */
export function usePollClock(intervalMs = 1000) {
  const [hidden, setHidden] = useState(() => typeof document !== "undefined" && document.hidden);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const onVisibility = () => {
      setHidden(document.hidden);
      setNow(Date.now());
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);
  useEffect(() => {
    if (hidden) return;
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [hidden, intervalMs]);
  return { hidden, now };
}
