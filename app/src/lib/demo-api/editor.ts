import type { SavedQuery } from "../../gen/SavedQuery";
import { demoEditor } from "../demo/editor";
import { t } from "../i18n";
import type { EditorApi } from "../api/editor";
import { desktopOnly, unsupported } from "./availability";
import { checksSample } from "./fixtures";
import type { DemoWorkspace } from "./workspace";

const SAVED_QUERIES = "culprit.demo.saved";

function load(): SavedQuery[] {
  try {
    return JSON.parse(localStorage.getItem(SAVED_QUERIES) ?? "[]");
  } catch {
    return [];
  }
}

function store(list: SavedQuery[]) {
  try {
    localStorage.setItem(SAVED_QUERIES, JSON.stringify(list));
  } catch {
    // The browser may disable local storage for this origin.
  }
}

const sameName = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
const timestamp = () => new Date().toISOString().slice(0, 19) + "Z";

/** Saved queries persist across demo instances in the browser. */
const savedQueries: Pick<EditorApi, "savedQueries" | "saveQuery" | "deleteSavedQuery" | "savedQueryRan"> = {
  savedQueries: async () => load().sort((a, b) => (b.last_run_at ?? b.updated_at).localeCompare(a.last_run_at ?? a.updated_at)),
  saveQuery: async (query) => {
    const list = load();
    const name = query.name.trim();
    const target = query.previous_name ?? name;
    if (!name || !query.sql.trim()) throw { code: "invalid_input", message: t("ui.demo_api.saved_query_incomplete"), hint: null };
    if (list.some((x) => sameName(x.name, name) && !sameName(x.name, target))) throw { code: "invalid_input", message: t("ui.demo_api.saved_query_exists", { name }), hint: null };
    const now = timestamp();
    const existing = list.find((row) => sameName(row.name, target));
    const saved: SavedQuery = {
      ...existing, name, sql: query.sql, connection: query.connection, description: query.description,
      created_at: existing?.created_at ?? now, updated_at: now, last_run_at: existing?.last_run_at ?? null,
    };
    store([saved, ...list.filter((row) => !sameName(row.name, target))]);
    return saved;
  },
  deleteSavedQuery: async (name) => store(load().filter((row) => !sameName(row.name, name))),
  savedQueryRan: async (name) => store(load().map((row) => sameName(row.name, name) ? { ...row, last_run_at: timestamp() } : row)),
};

export function demoEditorApi({ byConnection, savedConnection }: Pick<DemoWorkspace, "byConnection" | "savedConnection">): EditorApi {
  return {
    ...savedQueries,
    ...demoEditor((target) => byConnection(savedConnection(target).name), unsupported, () => desktopOnly(t("ui.demo_api.quick_filters"))),
    prepareRunApproval: async () => null,
    runApproved: unsupported,
    // Offline guidance only. The browser never runs SQL against a database.
    checkStatement: async (_engine, sql) => {
      const verb = (sql.trim().match(/^[(\s]*([A-Za-z]+)/)?.[1] ?? "").toUpperCase();
      const reads_only = ["SELECT", "WITH", "SHOW", "VALUES", "TABLE"].includes(verb) && !/\b(insert|update|delete|merge|into)\b/i.test(sql);
      const every = (verb === "UPDATE" || verb === "DELETE") && !/\bwhere\b/i.test(sql);
      return { reads_only, verb, warning: every ? t("ui.demo_api.no_where") : null, problem: null };
    },
    lintSql: async () => [],
    catalog: async (target) => {
      const snapshot = byConnection(savedConnection(target).name)?.snapshot;
      if (!snapshot) return { databases: [], tables: [], truncated: false };
      const tables = snapshot.tables.map((t) => ({
        schema: t.schema,
        name: t.name,
        view: false,
        columns: snapshot.columns.filter((c) => c.schema === t.schema && c.table === t.name).sort((a, b) => a.ordinal - b.ordinal).map((c) => ({ name: c.name, data_type: c.data_type })),
      }));
      return { databases: [], tables, truncated: false };
    },
    checks: checksSample,
  };
}
