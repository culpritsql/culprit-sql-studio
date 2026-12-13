import type { PreparedEditorSql } from "../../gen/PreparedEditorSql";
import type { CapturedEditorQuery } from "../../gen/CapturedEditorQuery";
import type { Catalog } from "../../gen/Catalog";
import type { CheckInfo } from "../../gen/CheckInfo";
import type { Finding } from "../../gen/Finding";
import type { ResultSet } from "../../gen/ResultSet";
import type { TablePreview } from "../../gen/TablePreview";
import type { TablePreviewOptions } from "../../gen/TablePreviewOptions";
import type { SavedQuery } from "../../gen/SavedQuery";
import type { SaveQuery } from "../../gen/SaveQuery";
import type { Engine } from "../../gen/Engine";
import type { StatementCheck } from "../../gen/StatementCheck";
import { ownedRequests, type Invoke } from "../owned-requests";

export interface EditorApi {
  prepareEditorSql(engine: Engine, sql: string): Promise<PreparedEditorSql>;
  prepareCapturedQuery(engine: Engine, text: string, parameters: string | null, compiled: string | null): Promise<CapturedEditorQuery>;
  previewSql(engine: Engine, options: TablePreviewOptions): Promise<string | null>;
  previewTable(name: string, options: TablePreviewOptions, signal?: AbortSignal, askedFor?: boolean): Promise<TablePreview>;
  prepareRunApproval(name: string, statements: string[]): Promise<string | null>;
  run(name: string, sql: string, limit: number, askedFor?: boolean): Promise<ResultSet>;
  runApproved(name: string, sql: string, limit: number, approval: string, askedFor?: boolean): Promise<[ResultSet, string | null]>;
  checkStatement(engine: Engine, sql: string): Promise<StatementCheck>;
  lintSql(name: string, sql: string): Promise<Finding[]>;
  checks(): Promise<CheckInfo[]>;
  catalog(name: string): Promise<Catalog>;
  savedQueries(): Promise<SavedQuery[]>;
  saveQuery(query: SaveQuery): Promise<SavedQuery>;
  deleteSavedQuery(name: string): Promise<void>;
  savedQueryRan(name: string): Promise<void>;
}

export function desktopEditor(invoke: Invoke): EditorApi {
  const preview = ownedRequests(invoke, "begin_preview", "cancel_preview");
  const run = (name: string, sql: string, limit: number, approval: string | null, askedFor?: boolean) =>
    invoke<[ResultSet, string | null]>("run_sql", { statement: { name, sql, limit, approval, asked_for: askedFor } });
  return {
    prepareEditorSql: (engine, sql) => invoke("prepare_editor_sql", { engine, sql }),
    prepareCapturedQuery: (engine, text, parameters, compiled) => invoke("prepare_captured_query", { engine, text, parameters, compiled }),
    previewSql: (engine, options) => invoke<string>("render_preview_sql", { engine, options }),
    previewTable: (name, options, signal, askedFor) => preview("preview_table", { name, options, askedFor }, signal),
    prepareRunApproval: (name, statements) => invoke("prepare_run_approval", { name, statements }),
    run: async (name, sql, limit, askedFor) => (await run(name, sql, limit, null, askedFor))[0],
    runApproved: run,
    checkStatement: (engine, sql) => invoke("check_statement", { engine, sql }),
    lintSql: (name, sql) => invoke("lint_sql", { name, sql }),
    checks: () => invoke("checks"),
    catalog: (name) => invoke("catalog", { name }),
    savedQueries: () => invoke("saved_queries"),
    saveQuery: (query) => invoke("save_query", { query }),
    deleteSavedQuery: (name) => invoke("delete_saved_query", { name }),
    savedQueryRan: (name) => invoke("saved_query_ran", { name }),
  };
}
