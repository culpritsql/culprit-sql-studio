import { expect, test } from "bun:test";
import type { Engine } from "../../gen/Engine";
import type { TablePreviewOptions } from "../../gen/TablePreviewOptions";
import type { Invoke } from "../owned-requests";
import { desktopEditor } from "./editor";

test("the editor uses the admitted Rust split and keeps its reply verbatim", async () => {
  const calls: unknown[] = [];
  const prepared = { statements: ["SELECT 'a;b'", "SELECT 2"], can_open: true };
  const editor = desktopEditor((async (command, args) => {
    calls.push({ command, args });
    return prepared;
  }) as Invoke);
  const sql = "SELECT 'a;b';\nGO\nSELECT 2;";
  expect(await editor.prepareEditorSql("mssql", sql)).toEqual(prepared);
  expect(calls).toEqual([{ command: "prepare_editor_sql", args: { engine: "mssql", sql } }]);
});

test("captured parameters travel with the original statement to the admitted Rust owner", async () => {
  const calls: unknown[] = [];
  const prepared = { body: "SELECT 2", parameters: "@P1 int", substituted: true, placeholders: 0, can_open: true };
  const editor = desktopEditor((async (command, args) => {
    calls.push({ command, args });
    return prepared;
  }) as Invoke);
  const input = { engine: "mssql", text: "SELECT @P1", parameters: "@P1 int", compiled: "@P1 = (2)" } as const;
  expect(await editor.prepareCapturedQuery(input.engine, input.text, input.parameters, input.compiled)).toEqual(prepared);
  expect(calls).toEqual([{ command: "prepare_captured_query", args: input }]);
});

test("preview text preserves the exact options and uses the reply without re-quoting", async () => {
  const calls: unknown[] = [];
  const options: TablePreviewOptions = {
    schema: " app ",
    table: 'order"details',
    order: { column: "cost", direction: "desc" },
    filter: "cost > 0 -- note",
    limit: 3,
  };
  const rendered = 'SELECT * FROM " app "."order""details" WHERE (\ncost > 0 -- note\n) ORDER BY "cost" DESC LIMIT 3';
  const editor = desktopEditor((async (command, args) => {
    calls.push({ command, args });
    return rendered;
  }) as Invoke);
  expect(await editor.previewSql("postgres", options)).toBe(rendered);
  expect(calls).toEqual([{ command: "render_preview_sql", args: { engine: "postgres", options } }]);
});

test("the desktop adapters propagate roster refusals without a local SQL fallback", async () => {
  const refused = { code: "unsupported", message: "Unknown engine: eighth", hint: null };
  const editor = desktopEditor(async () => { throw refused; });
  const engine = "eighth" as Engine;
  await expect(editor.prepareEditorSql(engine, "SELECT 1")).rejects.toEqual(refused);
  await expect(editor.prepareCapturedQuery(engine, "SELECT 1", null, null)).rejects.toEqual(refused);
  await expect(editor.previewSql(engine, { schema: "app", table: "orders", limit: 3, filter: null, order: null })).rejects.toEqual(refused);
});
