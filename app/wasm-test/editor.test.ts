import { expect, test } from "bun:test";
import pgDemo from "../../fixtures/demo/pg-demo.report.json";
import type { Engine } from "../src/gen/Engine";
import type { Report } from "../src/gen/Report";
import type { TablePreviewOptions } from "../src/gen/TablePreviewOptions";
import { EditorExecution, type ExecutionApi, type Output } from "../src/lib/editor-execution";
import { fromRust } from "../src/lib/rust-json";
import { demoEditor } from "../src/lib/demo/editor";

const report = fromRust<Report>(pgDemo);
const engine = report.snapshot.server.engine;
const connection = { name: report.snapshot.connection, preference_scope: "shown" };
const unsupported = async () => { throw new Error("Unsupported demo statement"); };
const unsupportedFilter = async () => { throw new Error("Unsupported demo filter"); };
const client = demoEditor(({ name }) => name === connection.name ? report : null, unsupported, unsupportedFilter,
  () => import("../../packages/culprit-wasm/pkg/index.js"));

test("the demo editor runs both fixture reads and explains only the last statement", async () => {
  const first = "SELECT * FROM public.orders";
  const last = "SELECT * FROM public.customers";
  const sql = first + "; " + last + ";";
  const planned: string[] = [];
  const shown: Output[] = [];
  const plan = report.snapshot.workload?.queries.find((query) => query.plan)?.plan;
  if (!plan) throw new Error("Expected a captured plan in the demo");
  const api: ExecutionApi = {
    ...client,
    explain: async (_connection, statement) => { planned.push(statement); return plan; },
    prepareRunApproval: async () => null,
    checkStatement: unsupported,
    lintSql: async () => [],
    runApproved: unsupported,
  };
  const editor = new EditorExecution(async () => api, (_tab, output) => shown.push(output), () => {});

  expect(await editor.run("query", { connection, engine, sql, limit: 100, production: false })).toBe("rows");
  const rows = shown.at(-1);
  expect(rows?.kind).toBe("rows");
  if (rows?.kind !== "rows") throw new Error("Expected both result sets");
  expect(rows.results.map((entry) => entry.sql)).toEqual([first, last]);
  expect(rows.results.map((entry) => entry.result.columns)).toEqual([
    ["id", "customer_id", "status", "total", "note", "created_at"],
    ["id", "email", "name", "region", "created_at"],
  ]);
  expect(rows.results.every((entry) => entry.result.rows.length > 0)).toBe(true);

  expect(await editor.explain("query", connection, engine, sql, "estimated")).toBe("plan");
  expect(planned).toEqual([last]);
});

test("demo statement boundaries respect generated grammar, including the shared Postgres syntax", async () => {
  const cases: [Engine, string, string][] = [
    ["mssql", "SELECT [a]];b] /* ; /* nested ; */ comment */", "\r\nGO 2 -- batch\r\n"],
    ["postgres", "SELECT $tag$; <table>$tag$, E'a\\';b'", ";"],
    ["yugabyte", "SELECT $$a;b$$, \"a;name\"", ";"],
    ["mysql", "SELECT 'a\\';b', `name;part` # ; comment", "\n;"],
    ["sqlite", "SELECT 'ends with a backslash\\', [a;b]", ";"],
    ["clickhouse", "SELECT $2$semi;colon$2$, “name;part”", ";"],
  ];
  for (const [owner, first, separator] of cases) {
    expect(await client.prepareEditorSql(owner, first + separator + "SELECT 2; -- end")).toEqual({
      statements: [first, "SELECT 2"],
      can_open: true,
    });
  }
  expect(await client.prepareEditorSql(engine, "-- nothing;\n; /* ; */ SELECT * FROM <table>;")).toEqual({
    statements: [], can_open: false,
  });
});

test("demo table preview returns the same quoted SQL as the editor draft", async () => {
  const options: TablePreviewOptions = { schema: "public", table: "orders", filter: null, order: null, limit: 3 };
  const sql = 'SELECT * FROM "public"."orders" LIMIT 3';
  expect(await client.previewSql(engine, options)).toBe(sql);
  const preview = await client.previewTable(connection, options);
  expect(preview.sql).toBe(sql);
  expect(preview.result.rows).toHaveLength(3);
  expect(await client.run(connection, sql, 3)).toEqual(preview.result);
  const sorted = await client.previewTable(connection, { ...options, order: { column: "id", direction: "desc" } });
  expect(sorted.sql).toBe('SELECT * FROM "public"."orders" ORDER BY "id" DESC LIMIT 3');
  expect(sorted.result.rows.map((row) => row[0])).toEqual([3, 2, 1]);
  const filtered = { ...options, filter: "id > 1" };
  expect(await client.previewSql(engine, filtered)).toBeNull();
  await expect(client.previewTable(connection, filtered)).rejects.toThrow("Unsupported demo filter");
});

test("demo preview quotes identifier parts and keeps sort direction and limits bounded", async () => {
  const options: TablePreviewOptions = {
    schema: "app.name", table: 'order"; --', filter: null, order: { column: 'a"b', direction: "asc" }, limit: 20_000,
  };
  expect(await client.previewSql(engine, options)).toBe(
    'SELECT * FROM "app.name"."order""; --" ORDER BY "a""b" ASC LIMIT 10000',
  );
  expect(await client.previewSql("mssql", { ...options, table: "a]b", order: null, limit: 3 })).toBe(
    "SELECT TOP (3) * FROM [app.name].[a]]b]",
  );
  expect(await client.previewSql("clickhouse", { ...options, table: "a\\`b", order: null, limit: 3 })).toBe(
    "SELECT * FROM `app.name`.`a\\\\\\`b` LIMIT 3",
  );
});

test("captured values are substituted only for admitted native tokens", async () => {
  const parameters = "@par0 nvarchar(4000), @par1 int";
  const compiled = "@par0 = N'tenant-1', @par1 = (42)";
  const text = "SELECT [id] FROM [dbo].[orders] WHERE [customer_id] = @par0 AND [status] = @par1";
  expect(await client.prepareCapturedQuery("mssql", text, parameters, compiled)).toEqual({
    body: "SELECT [id] FROM [dbo].[orders] WHERE [customer_id] = N'tenant-1' AND [status] = 42",
    parameters, substituted: true, placeholders: 0, can_open: true,
  });
  const binds: [Engine, string][] = [["mssql", "@P1"], ["postgres", "$1"], ["mysql", "?"]];
  for (const [owner, bind] of binds) {
    const sql = "SELECT " + bind + ", '?', '$2', '@P2' -- ?";
    const prepared = await client.prepareCapturedQuery(owner, sql, null, null);
    expect(prepared.placeholders).toBe(1);
    expect(prepared.body).toBe(sql);
  }
  expect((await client.prepareCapturedQuery("mssql", "UPDATE t SET a=@par1", parameters, compiled)).can_open).toBe(false);
  await expect(client.prepareCapturedQuery("unknown" as Engine, text, parameters, compiled)).rejects.toThrow();
});

test("a missing browser package cannot fall back to another SQL scanner", async () => {
  const unavailable = demoEditor(() => report, unsupported, unsupportedFilter, () => null);
  await expect(unavailable.prepareEditorSql(engine, "SELECT 1")).rejects.toThrow("Unsupported demo statement");
});
