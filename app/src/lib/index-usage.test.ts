import { describe, expect, test } from "bun:test";
import postgresSnapshot from "../../../fixtures/postgres-demo.json";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import { fromRust, partial } from "../test/fixtures";
import { indexKey, indexUsage } from "./index-usage";

describe("indexUsage", () => {
  test("consumes Summary.index_usage when present and resolves unambiguous schemas on fallback", () => {
    const snapshot = fromRust<Snapshot>(postgresSnapshot);
    const query = snapshot.workload!.queries[0]!;
    const expectedKey = indexKey("public", "orders", "orders_customer_idx");
    const report = partial<Report>({
      snapshot,
      summary: { index_usage: [{ key: expectedKey, query_id: query.id, ops: ["Index Scan"] }] },
    });
    const fromSummary = indexUsage(report);
    expect(fromSummary.get(expectedKey)).toEqual([{ query, ops: ["Index Scan"] }]);

    report.summary.index_usage = [];
    const fallback = indexUsage(report);
    for (const key of fallback.keys()) {
      expect(key.startsWith(".")).toBe(false);
    }
  });
});
