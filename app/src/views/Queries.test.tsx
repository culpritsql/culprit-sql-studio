import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Report } from "../gen/Report";
import { duration } from "../lib/format";
import type { PlanVariant, QueryStat } from "../lib/report-workload";
import { partial } from "../test/fixtures";
import { comparisonOrder, PlanVariants, sortedBy } from "./Queries";

type Entries = Parameters<typeof sortedBy>[0];

test("a statement whose value nobody measured sorts after a measured zero, whichever column orders the table", () => {
  const entry = (id: string, measured: number | null) => partial<Entries[number]>({
    query: { id, executions: 1, max_time_ms: measured, cpu_time_ms: measured },
    figures: { rowsPerRun: measured, readsPerRun: measured },
  });
  const entries = [entry("unknown", null), entry("zero", 0), entry("most", 9)];
  for (const column of ["max", "rows", "reads", "cpu"] as const) {
    expect(sortedBy(entries, column).map(({ query }) => query.id)).toEqual(["most", "zero", "unknown"]);
  }
  expect(entries.map(({ query }) => query.id)).toEqual(["unknown", "zero", "most"]);
});

const plan = (id: string, executions: number, mean_time_ms: number) => partial<PlanVariant>({ id, executions, mean_time_ms, is_forced: false });

test("a comparison starts from the faster plan, and from the plan that ran most when an average is missing", () => {
  const [slow, fast, unrun] = [plan("slow", 900, 50), plan("fast", 2, 1), plan("unrun", 0, 0)];
  expect(comparisonOrder([slow, fast], "slow", "fast")).toEqual(["fast", "slow"]);
  expect(comparisonOrder([slow, fast], "fast", "slow")).toEqual(["fast", "slow"]);
  expect(comparisonOrder([slow, plan("equal", 1, 50)], "slow", "equal")).toEqual(["slow", "equal"]);
  // The 0 ms of a plan without a run is no average, and doesn't make it the faster one.
  expect(comparisonOrder([slow, unrun], "slow", "unrun")).toEqual(["slow", "unrun"]);
  expect(comparisonOrder([unrun, slow], "unrun", "slow")).toEqual(["slow", "unrun"]);
  expect(comparisonOrder([slow], "slow", "not-listed")).toEqual(["slow", "not-listed"]);
  expect(comparisonOrder([unrun], "not-listed", "unrun")).toEqual(["unrun", "not-listed"]);
  expect(comparisonOrder([unrun, plan("other", 0, 0)], "unrun", "other")).toEqual(["unrun", "other"]);
});

test("a plan without a counted run shows no average", () => {
  const query = partial<QueryStat>({ id: "q", plans: [plan("ran", 1, 4), plan("unrun", 0, 0)] });
  const html = renderToStaticMarkup(<PlanVariants report={partial<Report>({ findings: [] })} query={query} planId="ran" onChoose={() => {}} />);
  expect([...html.matchAll(/<b class="[^"]*">([^<]*)</g)].map((match) => match[1])).toEqual([duration(4), "—"]);
});
