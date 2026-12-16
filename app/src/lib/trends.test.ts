import { expect, test } from "bun:test";
import { hasSparkline } from "../components/Trends";
import type { Timeline } from "../gen/Timeline";
import type { QueryStat } from "./report-workload";
import { partial } from "../test/fixtures";

const timeline = partial<Timeline>({
  starts: ["2026-12-15T10:00:00Z", "2026-12-15T11:00:00Z", "2026-12-15T12:00:00Z", "2026-12-15T13:00:00Z"],
  end: "2026-12-15T14:00:00Z",
  time_ms: [100, 100, 100, 100],
  executions: [10, 10, 10, 10],
  unknown: null,
});

const query = (time_ms: (number | null)[], executions: (number | null)[]) => partial<QueryStat>({ trend: { time_ms, executions } });

test("a sparkline needs three buckets where the query ran", () => {
  expect(hasSparkline(query([10, 20, 30, null], [1, 2, 3, null]), timeline)).toBe(true);
  expect(hasSparkline(query([10, 20, null, null], [1, 2, 0, null]), timeline)).toBe(false);
  expect(hasSparkline(partial<QueryStat>({ trend: null }), timeline)).toBe(false);
  expect(hasSparkline(query([10, 20, 30, 40], [1, 2, 3, 4]), null)).toBe(false);
});
