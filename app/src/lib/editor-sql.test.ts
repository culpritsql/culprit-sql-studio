import { expect, test } from "bun:test";
import type { QueryStat } from "./report-workload";
import type { Engine } from "../gen/Engine";
import type { Finding } from "../gen/Finding";
import { partial } from "../test/fixtures";
import { capturedEditorInput, editorDraft, locateFindingSpan } from "./editor-sql";

test("unknown engines do not attempt to reinterpret a raw change or captured query", () => {
  const text = "(@P1 int) SELECT @P1;";
  const engine = "eighth" as Engine;
  expect(capturedEditorInput(engine, text)).toBeNull();
  expect(capturedEditorInput(engine, partial<QueryStat>({ text }))).toBeNull();
  expect(capturedEditorInput("mssql", text)).toEqual({ engine: "mssql", text, parameters: null, compiled: null });
});

test("captured query preparation forwards recorded parameters and compiled plan values verbatim", () => {
  const text = "SELECT [id] FROM [dbo].[orders] WHERE [customer_id] = @par0 AND [status] = @par1";
  const parameters = "@par0 nvarchar(4000), @par1 int";
  const compiled = "@par0 = N'tenant-1', @par1 = (42)";
  const query = partial<QueryStat>({ text, parameters, plans: [{ compiled }] });
  expect(capturedEditorInput("mssql", query)).toEqual({ engine: "mssql", text, parameters, compiled });
});

test("the editor never borrows compiled data from a different plan or truncated display properties", () => {
  const query = partial<QueryStat>({
    text: "SELECT @P1", plan_id: "current", parameters: null,
    plan: { facts: {}, props: { Parameters: "@P1 = (9)" } },
    plans: [{ id: "other", compiled: "@P1 = (1)" }, { id: "current", compiled: "@P1 = (2)" }],
  });
  expect(capturedEditorInput("mssql", query)?.compiled).toBe("@P1 = (2)");
  expect(capturedEditorInput("mssql", { ...query, plan_id: "missing" })?.compiled).toBeNull();
  expect(capturedEditorInput("mssql", { ...query, plan_id: null })?.compiled).toBeNull();
});

test("recorded multiline notes cannot escape the comment or change the prepared statement", () => {
  const body = "SELECT N'tenant-1'\nFROM [dbo].[orders]";
  const prepared = { body, parameters: "@P1\r\nint", substituted: true, placeholders: 0, can_open: true };
  const draft = editorDraft(prepared, "@P1 =\r\nN'tenant-1'");
  expect(draft.startsWith("-- ")).toBe(true);
  expect(draft.slice(draft.indexOf("\n") + 1)).toBe(body);
  const unbound = { ...prepared, substituted: false, placeholders: 1 };
  expect(editorDraft(unbound, null).split("\n")[0]).toContain("@P1 int");
  expect(editorDraft({ ...unbound, parameters: null }, null).startsWith("-- ")).toBe(true);
  expect(editorDraft({ ...prepared, substituted: false, parameters: null }, null)).toBe(body);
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
