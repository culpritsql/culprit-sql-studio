import { ArrowDown, ArrowUp, Filter, Play, SquarePen, X } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { NativeErrorDetail } from "../components/NativeErrorDetail";
import { ResultGrid } from "../components/ResultGrid";
import type { Engine } from "../gen/Engine";
import type { ColumnSort } from "../gen/ColumnSort";
import type { Report } from "../gen/Report";
import type { TablePreview } from "../gen/TablePreview";
import type { TablePreviewOptions } from "../gen/TablePreviewOptions";
import type { TableStat } from "../gen/TableStat";
import { api, operationError } from "../lib/api";
import { t } from "../lib/i18n";
import { LatestRequest } from "../lib/requests";
import { admitEngine } from "../lib/engines";
import { nextColumnSort } from "../lib/schema-model";
import { getState, shownConnection } from "../lib/store";
import { openEditor } from "../lib/navigation";
import "./schema-data.css";

const ROWS = 1000;
type Preview = TablePreview & { options: TablePreviewOptions };

/** A deliberate, bounded server read. Draft filters never change the displayed result until explicitly applied. */
export function SchemaData({ report, table }: { report: Report; table: TableStat }) {
  const { snapshot } = report;
  const [filter, setFilter] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setError] = useState<ReturnType<typeof operationError> | null>(null);
  const error = failure?.error;
  const request = useRef(new LatestRequest());
  const running = useRef(false);
  const pending = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const help = useId();
  useEffect(() => () => { request.current.invalidate(); pending.current?.abort(); }, []);
  const order = preview?.options.order ?? null;
  const applied = preview?.options.filter ?? "";
  const dirty = filter.trim() !== applied;
  const engine = snapshot.server.engine;
  const draft = useMemo<TablePreviewOptions>(() => ({
    schema: table.schema, table: table.name, filter: filter.trim() || null, order, limit: ROWS,
  }), [table.schema, table.name, filter, order]);
  const [rendered, setRendered] = useState<{ engine: Engine; draft: TablePreviewOptions; sql: string | null }>();
  const sql = rendered?.engine === engine && rendered.draft === draft ? rendered.sql : null;
  useEffect(() => {
    if (!admitEngine(engine)) return;
    let live = true;
    const timer = window.setTimeout(() => {
      void api().then(async (client) => {
        if (!live) return;
        const sql = await client.previewSql(engine, draft);
        if (live) setRendered({ engine, draft, sql });
      }).catch(() => { if (live) setRendered({ engine, draft, sql: null }); });
    }, draft.filter ? 150 : 0);
    return () => { live = false; window.clearTimeout(timer); };
  }, [engine, draft]);
  const types = useMemo(() => Object.fromEntries(snapshot.columns
    .filter((column) => column.schema === table.schema && column.table === table.name)
    .map((column) => [column.name.toLowerCase(), column.data_type])), [snapshot.columns, table]);

  const run = async (nextOrder: ColumnSort | null = order, nextFilter = filter) => {
    if (running.current) return;
    running.current = true;
    const owns = request.current.start();
    const controller = new AbortController();
    pending.current = controller;
    const options: TablePreviewOptions = { schema: table.schema, table: table.name, filter: nextFilter.trim() || null, order: nextOrder, limit: ROWS };
    setBusy(true); setError(null);
    try {
      const target = shownConnection(snapshot.connection);
      const result = await (await api()).previewTable(target, options, controller.signal, true);
      if (owns() && getState().active === snapshot.connection) setPreview({ ...result, options });
    } catch (error) {
      if (owns() && getState().active === snapshot.connection) setError(operationError(error));
    } finally {
      running.current = false;
      if (pending.current === controller) pending.current = null;
      if (owns()) setBusy(false);
    }
  };

  return <div className="data-tab" aria-busy={busy}>
    <form className="data-filter-bar" onSubmit={(event) => { event.preventDefault(); void run(); }}>
      <div className="data-filter-input"><Filter size={14} aria-hidden="true" /><span>WHERE</span>
        <input ref={input} aria-label={t("ui.schema_data.quick_filter")} aria-describedby={help} value={filter} maxLength={16384} spellCheck={false} autoComplete="off"
          placeholder="status = 'open' AND amount > 100" onChange={(event) => setFilter(event.target.value)} />
        {filter && <button type="button" className="icon-btn" aria-label={t("ui.schema_data.clear_filter")} disabled={busy} onClick={() => {
          setFilter(""); setError(null); input.current?.focus(); if (applied) void run(order, "");
        }}><X size={13} /></button>}
      </div>
      <button className="btn primary" type="submit" disabled={busy}>{busy ? <span className="spinner" /> : <Play size={12} />}
        {busy ? t("ui.schema_data.reading") : !preview ? t("ui.schema_data.preview_rows", { count: ROWS }) : dirty ? t("ui.schema_data.apply_filter") : t("ui.common.refresh")}</button>
      {sql && <button className="btn ghost" type="button" onClick={() => openEditor({ kind: "draft", sql })}><SquarePen size={12} /> {t("ui.common.open_in_editor")}</button>}
    </form>
    <div className="data-preview-meta">
      <span id={help}>{preview ? t("ui.schema_data.up_to", { count: ROWS }) : t("ui.schema_data.nothing_fetched")}</span>
      {order && <button type="button" className="data-sort-chip" disabled={busy} title={t("ui.schema_data.clear_sorting")} onClick={() => void run(null, applied)}>
        <span>{order.column}</span>{order.direction === "asc" ? <ArrowUp size={12} /> : <ArrowDown size={12} />}<X size={11} />
      </button>}
      {dirty && preview && <span className="data-draft">{t("ui.schema_data.not_applied")}</span>}
    </div>
    {error && <div className="notice error" role="alert"><div><b>{t("ui.schema_data.read_failed")}</b> {error.message}{error.hint && <div>{error.hint}</div>}<NativeErrorDetail text={failure?.nativeDetail} /></div></div>}
    {!preview && !busy && <p className="muted data-note">{t("ui.schema_data.note")}</p>}
    {!preview && busy && <div className="empty" style={{ padding: 30 }}><span className="spinner" /> {t("ui.schema_data.reading_rows")}</div>}
    {preview && <ResultGrid result={preview.result} types={types} order={order} sortDisabled={busy}
      summary={preview.result.truncated
        ? t("ui.schema_data.loaded_partial", { count: preview.result.rows.length, limit: ROWS })
        : t("ui.schema_data.loaded", { count: preview.result.rows.length, limit: ROWS })}
      onSort={(column) => void run(nextColumnSort(order, column), applied)} />}
    {(preview?.sql || sql) && <details className="data-query"><summary>{preview?.sql ? t("ui.schema_data.preview_sql") : t("ui.schema_data.sql")}</summary><pre>{preview?.sql || sql}</pre></details>}
  </div>;
}
