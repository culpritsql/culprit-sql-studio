import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { LiveState } from "../gen/LiveState";
import { t } from "../lib/i18n";
import { blockingEvidence } from "../test/blocking";
import { LiveCalm } from "./LiveCalm";

const shown = (state: LiveState | null, stopped = false) => {
  const html = renderToStaticMarkup(<LiveCalm state={state} active={0} stopped={stopped} />).replaceAll("&#x27;", "'");
  return { says: (["reading", "not_read_yet", "no_blocking", "limited", "lock_waits"] as const).filter((name) => html.includes(t(`ui.live.${name}`))), green: /pulse|good/.test(html) };
};
const quiet = (): LiveState => ({ ...blockingEvidence(), sessions: [], blocking: null });

test("before the first read Live claims nothing about blocking", () => {
  expect(shown(null)).toEqual({ says: ["reading"], green: false });
  expect(shown(null, true)).toEqual({ says: ["not_read_yet"], green: false });
  expect(shown(quiet())).toEqual({ says: ["no_blocking"], green: true });
  expect(shown(quiet(), true)).toEqual({ says: ["no_blocking"], green: true });
});

test("a login that can't see others gets no count of active sessions", () => {
  const counted = (state: LiveState) => renderToStaticMarkup(<LiveCalm state={state} active={0} stopped={false} />).includes(t("ui.live.active_sessions", { n: 0, count: "0" }));
  expect(counted(quiet())).toBe(true);
  expect(counted({ ...quiet(), blocking_incomplete: true, unseen_sessions: "The login reader can't see others." })).toBe(false);
});

test("whether an answer without chains is complete is the backend's decision", () => {
  const waiting = blockingEvidence().sessions.slice(0, 1).map((session) => ({ ...session, waiting_on_lock: true }));
  expect(shown({ ...quiet(), blocking_incomplete: true })).toEqual({ says: ["limited"], green: false });
  expect(shown({ ...quiet(), blocking_incomplete: true, sessions: waiting })).toEqual({ says: ["lock_waits"], green: false });
});
