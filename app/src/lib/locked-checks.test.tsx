import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import mssql from "../../../fixtures/demo/mssql-demo.report.json" with { type: "json" };
import type { Capability } from "../gen/Capability";
import type { Engine } from "../gen/Engine";
import type { Report } from "../gen/Report";
import { fromRust } from "../test/fixtures";
import { Locked } from "../views/Overview";

function needs(engine: Engine, missing: Capability[]): string {
  const report = structuredClone(fromRust<Report>(mssql));
  report.snapshot.server.engine = engine;
  report.locked = [{ ...report.locked[0]!, missing }];
  return renderToStaticMarkup(<Locked report={report} />);
}

test("locked checks say what they need in the words of the engine", () => {
  expect(needs("mssql", ["query-store", "estimated-plans"])).toContain("needs Query Store, Estimated plans (SHOWPLAN).");
  expect(needs("sqlite", ["estimated-plans"])).toContain("needs Estimated plans (EXPLAIN QUERY PLAN).");
  expect(needs("postgres", ["statement-stats", "index-usage"])).toContain("needs pg_stat_statements, Index usage statistics.");
});
