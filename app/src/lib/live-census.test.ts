import { expect, test } from "bun:test";
import type { LiveState } from "../gen/LiveState";
import type { Session } from "../gen/Session";
import { blockingEvidence } from "../test/blocking";
import { sessionCensusLive } from "../test/session-census";
import { partial } from "../test/fixtures";
import { appendSample, liveSessionPresentation, type Sample, sampledSeries, sessionPresentationKey } from "./live-census";

function singleCurrentState() {
  const state = sessionCensusLive("mars");
  state.sessions = state.sessions.slice(0, 1);
  const read = state.activity_census!;
  read.observations = read.observations.slice(0, 1);
  if (read.source.observation.kind === "activity") {
    const native = read.source.observation.data.snapshot;
    native.observations = 1;
    native.native_rows = 1;
    native.coverage.records = 1;
  }
  return state;
}

test("current census inspection uses the backend decision even when the display looks active", () => {
  const state = singleCurrentState();
  const session = state.sessions[0]!;
  session.state = "running";
  session.progress_eligible = false;
  expect(liveSessionPresentation(state).canInspect(session)).toBe(false);
  session.progress_eligible = true;
  expect(liveSessionPresentation(state).canInspect(session)).toBe(true);
});

test("acquired census without a derived eligibility decision cannot dispatch inspection", () => {
  const state = singleCurrentState();
  state.sessions[0]!.progress_eligible = undefined;
  expect(liveSessionPresentation(state).canInspect(state.sessions[0]!)).toBe(false);
});

test("a current provider without acquired census retains independent session inspection", () => {
  const session = partial<Session>({ id: "42", state: "running" });
  const state = partial<LiveState>({ sessions: [session] });
  expect(liveSessionPresentation(state).canInspect(session)).toBe(true);
  session.state = "sleeping";
  expect(liveSessionPresentation(state).canInspect(session)).toBe(false);
});

test("detail belongs to an inspectable activity, never the next request under the same session ID", () => {
  const state = singleCurrentState();
  const session = state.sessions[0]!;
  session.progress_eligible = true;
  const key = sessionPresentationKey(session);
  expect(liveSessionPresentation(state).inspectable(key)).toBe(session);
  session.progress_eligible = false;
  expect(liveSessionPresentation(state).inspectable(key)).toBeNull();
  session.progress_eligible = true;
  session.activity_key!.request!.generation = "replacement";
  expect(liveSessionPresentation(state).inspectable(key)).toBeNull();
  expect(liveSessionPresentation(state).inspectable(sessionPresentationKey(session))).toBe(session);
});

test("ambiguous session-only observations cannot open a detail request", () => {
  const session = partial<Session>({ id: "42", state: "running" });
  const census = liveSessionPresentation(partial<LiveState>({ sessions: [session, { ...session }] }));
  expect(census.canInspect(session)).toBe(false);
  expect(census.inspectable("42")).toBeNull();
});

test("the number of waiting sessions is the one the backend counted", () => {
  const live = blockingEvidence();
  live.blocking!.waiting = 7;
  expect(liveSessionPresentation(live).blocked).toBe(7);
  live.blocking = null;
  expect(liveSessionPresentation(live).blocked).toBe(0);
});

test("an incomplete read counts at least the sessions it found and leaves a gap in the chart", () => {
  const live = { ...blockingEvidence(), blocking_incomplete: true };
  expect(liveSessionPresentation(live)).toMatchObject({ waiting: live.blocking!.waiting, blocked: null });
  expect(liveSessionPresentation(null).blocked).toBeNull();
});

test("samples from before a pause aren't joined to new ones and drop out by their age", () => {
  const at = (...times: number[]) => times.reduce<Sample[]>((samples, time) => appendSample(samples, { at: time, active: 1, blocked: null }, 60), []);
  expect(at(0, 5, 10).map((sample) => sample.at)).toEqual([0, 5, 10]);
  expect(at(0, 5, 3600).map((sample) => sample.at)).toEqual([3600]);
  const scale = { x: (time: number) => time, y: (value: number) => value, floor: 9 };
  expect(sampledSeries(at(0, 5, 20, 40, 45), "active", 5, scale).line).toBe("M0.0,1.0L5.0,1.0L20.0,1.0M40.0,1.0L45.0,1.0");
  expect(sampledSeries(at(0, 5), "blocked", 5, scale).line).toBe("");
});
