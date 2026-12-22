import type { CapturedEditorQuery } from "../../gen/CapturedEditorQuery";
import type { EditorPreview } from "../../gen/EditorPreview";
import type { Engine } from "../../gen/Engine";
import type { PreparedEditorSql } from "../../gen/PreparedEditorSql";
import type { Report } from "../../gen/Report";
import type { TablePreviewOptions } from "../../gen/TablePreviewOptions";
import type { Api } from "../api";
import { demoRows, demoTableRows } from "../demo-rows";
import { engineFacts } from "../engines";
import { lazyResource } from "../requests";
import type { SavedConnectionTarget } from "../saved-target";

/** The demo needs only the public offline editor operations. No parser or policy lives here. */
interface EditorModule {
  init(): Promise<void>;
  prepareEditorSql(engine: Engine, text: string, showWrites: boolean): PreparedEditorSql;
  prepareCapturedQuery(engine: Engine, text: string, parameters: string | null, compiled: string | null): CapturedEditorQuery;
  editorPreview(engine: Engine, options: TablePreviewOptions): EditorPreview | null;
}

function browserEditor() {
  // Desktop builds have a native adapter and do not require a generated browser package.
  if (import.meta.env.TAURI_ENV_PLATFORM) return null;
  const [load] = Object.values(import.meta.glob<EditorModule>("../../../../packages/culprit-wasm/pkg/index.js"));
  return load?.() ?? null;
}

type DemoEditor = Pick<Api, "prepareEditorSql" | "prepareCapturedQuery" | "previewSql" | "previewTable" | "run">;

export function demoEditor(
  reportFor: (connection: SavedConnectionTarget) => Report | null,
  unsupported: () => Promise<never>,
  unsupportedFilter: () => Promise<never>,
  load: () => Promise<EditorModule> | null = browserEditor,
): DemoEditor {
  const editor = lazyResource(async () => {
    const module = await load();
    if (!module) return unsupported();
    await module.init();
    return module;
  });
  return {
    prepareEditorSql: async (engine, raw) => (await editor()).prepareEditorSql(engine, raw, engineFacts(engine).abilities.writes),
    prepareCapturedQuery: async (engine, text, parameters, compiled) =>
      (await editor()).prepareCapturedQuery(engine, text, parameters, compiled),
    previewSql: async (engine, options) => (await editor()).editorPreview(engine, options)?.sql ?? null,
    previewTable: async (connection, options) => {
      if (options.filter?.trim()) return unsupportedFilter();
      const report = reportFor(connection);
      if (!report) return unsupported();
      const preview = (await editor()).editorPreview(report.snapshot.server.engine, options);
      if (!preview) return unsupported();
      const { sql, limit } = preview;
      const result = demoTableRows(report, options.schema, options.table, limit);
      if (!result) return unsupported();
      if (options.order) {
        const { column, direction } = options.order;
        const index = result.columns.indexOf(column);
        if (index >= 0) result.rows.sort((a, b) => {
          const [av, bv] = [a[index], b[index]];
          const compare = av == null ? bv == null ? 0 : -1 : bv == null ? 1 : typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
          return direction === "desc" ? -compare : compare;
        });
      }
      return { sql, result };
    },
    run: async (connection, sql) => demoRows(reportFor(connection), sql) ?? unsupported(),
  };
}
