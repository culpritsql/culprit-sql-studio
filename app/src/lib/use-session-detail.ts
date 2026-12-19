import { useCallback, useEffect, useRef, useState } from "react";
import type { Session } from "../gen/Session";
import { type liveSessionPresentation, sessionPresentationKey } from "./live-census";

const HIGHLIGHT_MS = 1800;

/** The native progress call accepts a session ID. Retire the panel when its exact activity disappears. */
export function useSessionDetail(census: ReturnType<typeof liveSessionPresentation>, visible: boolean) {
  const [watching, setWatching] = useState<string | null>(null);
  const selected = visible ? census.inspectable(watching) : null;
  const close = useCallback(() => setWatching(null), []);
  useEffect(() => {
    if (watching != null && !selected) close();
  }, [watching, selected, close]);

  const toggle = (session: Session) => {
    if (!census.canInspect(session)) return;
    const key = sessionPresentationKey(session);
    setWatching((previous) => previous === key ? null : key);
  };
  return { selected, toggle, close };
}

/** A second locate replaces the previous highlight and its timer, even on the same row. */
export function useSessionLocation() {
  const tableRef = useRef<HTMLDivElement>(null);
  const [location, setLocation] = useState<{ id: string } | null>(null);
  const locate = (id: string) => {
    setLocation({ id });
    tableRef.current?.querySelector(`[data-session="${CSS.escape(id)}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  };
  useEffect(() => {
    if (!location) return;
    const timer = setTimeout(() => setLocation(null), HIGHLIGHT_MS);
    return () => clearTimeout(timer);
  }, [location]);
  return { tableRef, locate, located: location?.id };
}
