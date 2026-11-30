import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ClickHouseHealth, SourceRecords, clickhouseObservations } from "../views/clickhouse/ClickHouseHealth";
import type { ClickHouseObservation } from "../gen/ClickHouseObservation";
import type { Snapshot } from "../gen/Snapshot";
import { fromRust } from "../test/fixtures";
import capture from "../../../fixtures/clickhouse-demo.json";

function setClickhouseRows(snapshot: Snapshot, rows: ClickHouseObservation[]) {
  snapshot.observations = rows.map((row) => ({
    source: "clickhouse",
    scope: "database",
    body: { kind: "engine", data: { engine: "clickhouse", fact: { kind: "observation", data: row } } },
  }));
}

test("Health flags incomplete coverage while folded and the source drilldown preserves escaped native evidence", () => {
  const snapshot = fromRust<Snapshot>(structuredClone(capture));
  const failure = clickhouseObservations(snapshot).find(row => row.kind === "failure");
  expect(failure).toBeDefined();
  if (failure?.kind !== "failure") throw new Error("missing fixture failure");
  failure.observation.query_id = "<script>native-query-id</script>";
  const source = snapshot.sources?.find(source => source.source === "system.replicas");
  if (!source) throw new Error("missing replica coverage");
  source.state = "unavailable";
  source.reason = { text: "permission denied by source" };
  const html = renderToStaticMarkup(<ClickHouseHealth snapshot={snapshot} />);
  expect(html).toContain("Collection details");
  expect(html).toContain("1 source needs review");
  expect(html).not.toContain("system.replicas");
  const records = renderToStaticMarkup(<SourceRecords rows={[failure]} target={snapshot.identity ?? null} />);
  expect(records).toContain("TOO_MANY_PARTS");
  expect(records).toContain("Copy collector selection");
  expect(records).toContain("&lt;script&gt;native-query-id&lt;/script&gt;");
  expect(records).not.toContain("<script>native-query-id");
});

test("shared node pressure is visible with its scope and measured range even without chart rows", () => {
  const snapshot = fromRust<Snapshot>(structuredClone(capture));
  setClickhouseRows(snapshot, fromRust([{kind: "node-pressure", observation: {
    node: "shared-a", database: "orders", first_minute: 1735690200, metric: "replicated-merge-queue",
    values: [8, 10, 12, 14, 16],
  }}]));
  const html = renderToStaticMarkup(<ClickHouseHealth snapshot={snapshot} />);
  expect(html).toContain("Shared node health · shared-a");
  expect(html).toContain("from 8 to 16 over five minutes");
});


test("a shared worker pool capture exposes the measured job queue time without an execution", () => {
  const snapshot = fromRust<Snapshot>(structuredClone(capture));
  setClickhouseRows(snapshot, [{
    kind: "worker-pool-window",
    observation: { node: "pool-node", until_minute: 1735690500n, minutes: [
      { minute: 1735690440n, intervals: 59n, wait_us: 85000000n, scheduled_jobs: 1200n },
    ] },
  }]);
  const html = renderToStaticMarkup(<ClickHouseHealth snapshot={snapshot} />);
  expect(html).toContain("Shared node health · pool-node");
  expect(html).toContain("Global job queue time per minute");
});
