import { expect, test } from "bun:test";
import type { ClickHouseWorkerExecution } from "../../gen/ClickHouseWorkerExecution";
import type { StateSourceCoverage } from "../../gen/StateSourceCoverage";
import type { ClickHouseRequestIdentity } from "../../gen/ClickHouseRequestIdentity";
import { coordinatorExecutions, workerEvidence } from "./clickhouseWorkers";

const original: ClickHouseRequestIdentity = {
  node: "coordinator",
  database: "events",
  query_id: "shared-id",
  started_us: 100n,
  ended_us: 900n,
};
const worker: ClickHouseWorkerExecution = {
  node: "member-2",
  database: "events",
  query_id: "worker",
  initial_query_id: "shared-id",
  initial_started_us: 100n,
  started_us: 110n,
  ended_us: 800n,
  query_duration_ms: 1n,
  read_rows: 2n,
  read_bytes: 10n,
  memory_usage: 200n,
  exception_code: 0,
};
const source: StateSourceCoverage = {
  source: "system.query_log.workers",
  state: "collected",
  records: 1,
  complete_scope: true,
  error_code: null,
  stopped: null,
};
function capture(workers: ClickHouseWorkerExecution[], coverage: StateSourceCoverage = source) {
  return {
    read_complete: true,
    sources: [coverage],
    observations: workers.map(observation => ({ kind: "worker-execution" as const, observation })),
  };
}
test("a worker requires the same database, coordinator query ID and initial time across overlapping captures", () => {
  const other = [
    { ...worker, initial_started_us: 99n },
    { ...worker, database: "another" },
    { ...worker, initial_query_id: "another" },
  ];
  expect(workerEvidence([capture([worker, ...other]), capture([worker])], original, true)).toEqual({
    coverage: "observed",
    workers: [worker],
  });
});
test("an incomplete archive window or source preserves individual workers and reports partial coverage", () => {
  expect(workerEvidence([capture([worker])], original, false)).toEqual({ coverage: "partial", workers: [worker] });
  expect(
    workerEvidence([capture([worker], { ...source, state: "partial", complete_scope: false })], original, true)
      .coverage,
  ).toBe("partial");
});
test("a completed empty sample is distinguishable from a missing or unreadable worker log", () => {
  expect(workerEvidence([capture([], { ...source, state: "empty", records: 0 })], original, true).coverage).toBe(
    "observed",
  );
  expect(
    workerEvidence([capture([], { ...source, state: "unavailable", complete_scope: false })], original, true)
      .coverage,
  ).toBe("unavailable");
  expect(workerEvidence([], original, true).coverage).toBe("unavailable");
});

test("multiple pressure counters point to the same coordinator execution while a reused query ID stays separate", () => {
  const pressure = {
    request: original, family: "22", query_duration_ms: 2000n, value: 2000n,
    event: "RWLockReadersWaitMilliseconds" as const,
  };
  const another = { ...original, started_us: 1200n, ended_us: 2300n };
  const coordinators = coordinatorExecutions([{
    read_complete: true,
    sources: [],
    observations: [
      { kind: "execution-pressure", observation: pressure },
      { kind: "execution-pressure", observation: { ...pressure, event: "RWLockWritersWaitMilliseconds" } },
      { kind: "execution-pressure", observation: { ...pressure, request: another } },
    ],
  }]);
  expect(coordinators).toHaveLength(2);
  expect(coordinators).toContainEqual(original);
  expect(coordinators).toContainEqual(another);
});
