import { expect, test } from "bun:test";
import type { QueryStat } from "./report-workload";
import type { Engine } from "../gen/Engine";
import { partial } from "../test/fixtures";
import {
  canOpenQueryInEditor,
  countPlaceholders,
  locateFindingSpan,
  prepareQueryForEditor,
  prepareRawQueryTextForEditor,
} from "./editor-sql";
import type { Finding } from "../gen/Finding";

test("a raw change row without admitted grammar keeps captured parameter text verbatim", () => {
  const text = "(@P1 int) SELECT @P1;";
  expect(prepareRawQueryTextForEditor(text, "eighth" as Engine)).toBe(text);
  expect(prepareRawQueryTextForEditor(text, "mssql")).not.toBe(text);
});

test("captured query handoff keeps the placeholder and compiled-parameter policy", () => {
  function assert(cond: unknown, msg: string): void {
    if (!cond) throw new Error(msg);
  }

  // 2. Parameterized write and 85-parameter IN list should NOT offer "Open in editor"
  const bulkDelete = `delete from [dbo].[orders] where [dbo].[orders].[id] in (${Array.from({ length: 85 }, (_, i) => `@par${i}`).join(", ")})`;
  assert(countPlaceholders(bulkDelete) === 85, "expected 85 placeholders");
  assert(canOpenQueryInEditor(bulkDelete) === false, "85-param DELETE should not offer Open in editor");
  assert(canOpenQueryInEditor("UPDATE [dbo].[orders] SET [status] = @par0 WHERE [id] = @par1") === false, "parameterized UPDATE should not offer Open in editor");
  assert(canOpenQueryInEditor("(@P1 int, @P2 int) DELETE FROM [dbo].[orders] WHERE [id] = @P1 AND [customer_id] = @P2") === false, "plan-cache parameterized DELETE with leading (@P1...) should not offer Open in editor");
  assert(canOpenQueryInEditor("SELECT [id], [status] FROM [dbo].[orders] WHERE [customer_id] = @par0 AND [status] = @par1") === true, "2-param SELECT should offer Open in editor");

  // 3. Preparing a SQL Server SELECT with compiled parameters substitutes the compiled values
  const dummyQuery: QueryStat = {
    id: "36794",
    query_hash: null,
    text: "SELECT [id], [status] FROM [dbo].[orders] WHERE [customer_id] = @par0 AND [status] = @par1",
    parameters: "@par0 nvarchar(4000), @par1 int",
    object_name: null,
    executions: 10,
    total_time_ms: 100,
    mean_time_ms: 10,
    max_time_ms: 20,
    stddev_time_ms: null,
    cpu_time_ms: 50,
    rows: 10,
    logical_reads: 100,
    physical_reads: 0,
    temporary_work: null,
    first_seen: null,
    last_seen: null,
    plans: [{
      id: "1",
      executions: 10,
      total_time_ms: 100,
      mean_time_ms: 10,
      first_seen: null,
      last_seen: null,
      is_forced: false,
      min_time_ms: 5,
      max_time_ms: 20,
      stddev_time_ms: null,
      compiled: "@par0 = N'tenant-1', @par1 = (42)",
      cpu_time_ms: 50,
      logical_reads: 100,
    }],
    plan: null,
    waits: [],
    trend: null,
    spread: null,
    costs: null,
    rows_affected: null,
    plan_id: "1",
    requests: null,
    resolved_write_target: null,
  };

  const prepared = prepareQueryForEditor(dummyQuery, "mssql");
  assert(prepared.includes("WHERE [customer_id] = N'tenant-1' AND [status] = 42"), "expected compiled values to be substituted");

});

test("a lint range from Rust highlights the first line of the unchanged source", () => {
  function assert(cond: unknown, msg: string): void {
    if (!cond) throw new Error(msg);
  }

  // 6. Lint finding statement-span matching and semicolon end-offset scanning
  function makeFinding(doc: string, statement: string): Finding {
    const start = doc.indexOf(statement);
    return partial<Finding>({
      summary: "La migration doit être vérifiée.",
      subject: { kind: "table", name: "public.orders" },
      facts: { statement: { sql: statement, start, end: start + statement.length, line: doc.slice(0, start).split("\n").length } },
    });
  }

  const migrationScript = `-- Migration header with a; semicolon in comment
CREATE FUNCTION noop() RETURNS void AS $body$
BEGIN
  PERFORM 1;
END;
$body$ LANGUAGE plpgsql;

/* Block comment before the locking statement; */
CREATE INDEX idx_orders_customer
  ON public.orders (customer_id);
`;

  const indexFinding = makeFinding(migrationScript, "CREATE INDEX idx_orders_customer\n  ON public.orders (customer_id);");
  const span = locateFindingSpan(migrationScript, indexFinding, migrationScript);
  assert(span !== null, "expected locateFindingSpan to find CREATE INDEX statement");
  expect(migrationScript.slice(...span!)).toBe("CREATE INDEX idx_orders_customer");
  expect(locateFindingSpan(migrationScript + " ", indexFinding, migrationScript)).toBeNull();
  expect(locateFindingSpan(migrationScript, partial<Finding>({ facts: {} }), migrationScript)).toBeNull();
});

test("the editor counts bind spellings outside strings and comments", () => {
  for (const bind of ["@P1", "$1", "?"]) {
    expect(countPlaceholders(`SELECT ${bind}, '?', '$2', '@P2' -- ?`)).toBe(1);
  }
});

test("unknown engines keep raw workload text when opening a query", () => {
  const engine = "eighth" as Engine;
  const query = partial<QueryStat>({ text: "(@P1 int) SELECT @P1;", parameters: "@P1 int" });
  expect(prepareQueryForEditor(query, engine)).toBe(query.text);
});
