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
import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";

export interface EditorApi {
  prepareEditorSql(engine: Engine, sql: string): Promise<PreparedEditorSql>;
  prepareCapturedQuery(engine: Engine, text: string, parameters: string | null, compiled: string | null): Promise<CapturedEditorQuery>;
  previewSql(engine: Engine, options: TablePreviewOptions): Promise<string | null>;
  previewTable(connection: SavedConnectionTarget, options: TablePreviewOptions, signal?: AbortSignal, askedFor?: boolean): Promise<TablePreview>;
  prepareRunApproval(connection: SavedConnectionTarget, statements: string[]): Promise<string | null>;
  run(connection: SavedConnectionTarget, sql: string, limit: number, askedFor?: boolean): Promise<ResultSet>;
  runApproved(connection: SavedConnectionTarget, sql: string, limit: number, approval: string, askedFor?: boolean): Promise<[ResultSet, string | null]>;
  checkStatement(engine: Engine, sql: string): Promise<StatementCheck>;
  lintSql(connection: SavedConnectionTarget, sql: string): Promise<Finding[]>;
  checks(): Promise<CheckInfo[]>;
  catalog(connection: SavedConnectionTarget): Promise<Catalog>;
  savedQueries(): Promise<SavedQuery[]>;
  saveQuery(query: SaveQuery): Promise<SavedQuery>;
  deleteSavedQuery(name: string): Promise<void>;
  savedQueryRan(name: string): Promise<void>;
}

export function desktopEditor(invoke: Invoke): EditorApi {
  const preview = ownedRequests(invoke, "begin_preview", "cancel_preview");
  const run = (connection: SavedConnectionTarget, sql: string, limit: number, approval: string | null, askedFor?: boolean) =>
    invoke<[ResultSet, string | null]>("run_sql", { statement: { target: savedConnectionTarget(connection), sql, limit, approval, asked_for: askedFor } });
  return {
    prepareEditorSql: (engine, sql) => invoke("prepare_editor_sql", { engine, sql }),
    prepareCapturedQuery: (engine, text, parameters, compiled) => invoke("prepare_captured_query", { engine, text, parameters, compiled }),
    previewSql: (engine, options) => invoke<string>("render_preview_sql", { engine, options }),
    previewTable: (connection, options, signal, askedFor) => preview("preview_table", { target: savedConnectionTarget(connection), options, askedFor }, signal),
    prepareRunApproval: (connection, statements) => invoke("prepare_run_approval", { target: savedConnectionTarget(connection), statements }),
    run: async (connection, sql, limit, askedFor) => (await run(connection, sql, limit, null, askedFor))[0],
    runApproved: run,
    checkStatement: (engine, sql) => invoke("check_statement", { engine, sql }),
    lintSql: (connection, sql) => invoke("lint_sql", { target: savedConnectionTarget(connection), sql }),
    checks: () => invoke("checks"),
    catalog: (connection) => invoke("catalog", { target: savedConnectionTarget(connection) }),
    savedQueries: () => invoke("saved_queries"),
    saveQuery: (query) => invoke("save_query", { query }),
    deleteSavedQuery: (name) => invoke("delete_saved_query", { name }),
    savedQueryRan: (name) => invoke("saved_query_ran", { name }),
  };
}
