import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import type { ClickHouseRequestIdentity } from "../../gen/ClickHouseRequestIdentity";
import type { ClickHouseWorkerExecution } from "../../gen/ClickHouseWorkerExecution";
import type { WindowClickHouseCapture } from "../../gen/WindowClickHouseCapture";
import { CLICKHOUSE_OBSERVATION_SOURCES, QUERY_FAMILY_OBSERVATION } from "./observation-sources";

type MemberCapture = Pick<WindowClickHouseCapture, "observations" | "sources" | "read_complete">;

export function workerKey(row: ClickHouseRequestIdentity | ClickHouseWorkerExecution) {
  return JSON.stringify([row.database, row.node, row.query_id, String(row.started_us), String(row.ended_us)]);
}

function requestsFor(row: ClickHouseObservation): ClickHouseRequestIdentity[] {
  switch (row.kind) {
    case "distributed-regression": {
      const {
        node,
        database,
        example: [query_id, started_us, ended_us],
      } = row.observation;
      return [{ node, database, query_id, started_us, ended_us }];
    }
    case "failure":
      return [row.observation];
    case "execution-pressure":
      return [row.observation.request];
    case "execution":
      return [row.observation.focus];
    case QUERY_FAMILY_OBSERVATION:
      return row.observation.resources?.examples.map(example => example.focus) ?? [];
    default:
      return [];
  }
}

export function coordinatorExecutions(captures: MemberCapture[]) {
  const coordinators = new Map<string, ClickHouseRequestIdentity>();
  for (const capture of captures) {
    for (const row of capture.observations) {
      for (const request of requestsFor(row)) coordinators.set(workerKey(request), request);
    }
  }
  return Array.from(coordinators.values());
}

type Coverage = "observed" | "partial" | "unavailable";
export function workerEvidence(
  captures: MemberCapture[],
  request: ClickHouseRequestIdentity,
  windowComplete: boolean,
) {
  const workers = new Map<string, ClickHouseWorkerExecution>();
  let readable = false;
  let partial = !windowComplete;
  for (const capture of captures) {
    const source = capture.sources.find(item => item.source === CLICKHOUSE_OBSERVATION_SOURCES["worker-execution"]);
    if (!source) continue;
    if (source.state === "unavailable" || source.state === "not-applicable") {
      partial = true;
      continue;
    }
    readable = true;
    partial ||= source.state === "partial" || !source.complete_scope || !capture.read_complete;
    for (const row of capture.observations) {
      if (row.kind !== "worker-execution") continue;
      const worker = row.observation;
      if (
        worker.database === request.database &&
        worker.initial_query_id === request.query_id &&
        worker.initial_started_us === request.started_us
      ) {
        workers.set(workerKey(worker), worker);
      }
    }
  }
  const coverage: Coverage = readable ? (partial ? "partial" : "observed") : "unavailable";
  return { coverage, workers: Array.from(workers.values()) };
}
