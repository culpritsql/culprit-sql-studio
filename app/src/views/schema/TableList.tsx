import { GitCompareArrows, Lightbulb, PanelLeftClose, Search, X } from "lucide-react";
import { type KeyboardEvent, type ReactNode, type Ref, useEffect, useId, useRef } from "react";
import { bytes, count, rowCount } from "../../lib/format";
import { t } from "../../lib/i18n";
import { tableLabel } from "../../lib/schema-model";
import { TABLE_SORTS, type TableCatalog, type TableMatch, type TableSort } from "./table-list";
import type { SchemaTables } from "./useSchemaTables";

const ADVISOR_ID = "tl-advisor";
const rowId = (key: string) => `tl-${key}`;

function activeOption({ advising, results, activeKey }: SchemaTables) {
  if (advising) return results.filtering ? undefined : ADVISOR_ID;
  return activeKey === undefined ? undefined : rowId(activeKey);
}

type TableListProps = {
  tables: SchemaTables;
  searchRef: Ref<HTMLInputElement>;
  onCollapse: () => void;
  onCompare: () => void;
};

export function TableList({ tables, searchRef, onCollapse, onCompare }: TableListProps) {
  const { catalog, results, advising, chooseTable, showAdvisor } = tables;
  const listId = useId();
  const listRef = useRef<HTMLDivElement>(null);
  const active = activeOption(tables);
  useEffect(() => {
    if (active) listRef.current?.querySelector(".tl-row.on")?.scrollIntoView({ block: "nearest" });
  }, [active]);

  return (
    <aside className="schema-list" aria-label={t("ui.schema.tables")}>
      <div className="tl-tools">
        <TableSearch tables={tables} searchRef={searchRef} listId={listId} active={active} />
        <button type="button" className="btn ghost icon" title={t("ui.schema.hide_tables", { key: "[" })} onClick={onCollapse}>
          <PanelLeftClose size={15} />
        </button>
      </div>
      <TableSortBar tables={tables} onCompare={onCompare} />
      <div className="tl-scroll" ref={listRef} id={listId} role="listbox" aria-label={t("ui.schema.tables")}>
        {!results.filtering && <AdvisorRow catalog={catalog} active={advising} onOpen={showAdvisor} />}
        {results.groups.map(([schema, rows]) => (
          <div key={schema} className="tl-group">
            {(catalog.schemaCount > 1 || !results.filtering) && (
              <div className="tl-group-head">
                <span>{schema}</span>
                <span className="muted">{rows.length}</span>
              </div>
            )}
            {rows.map((row) => (
              <TableOption key={row.key} row={row} active={active === rowId(row.key)}
                sort={results.sort} maxBytes={catalog.maxBytes} onChoose={chooseTable} />
            ))}
          </div>
        ))}
        {!results.ordered.length && <div className="tl-empty">{t("ui.schema.no_match", { query: results.query })}</div>}
      </div>
    </aside>
  );
}

type SearchProps = Pick<TableListProps, "tables" | "searchRef"> & { listId: string; active?: string };

function TableSearch({ tables, searchRef, listId, active }: SearchProps) {
  const { results: { query }, setQuery, acceptSearch, move } = tables;
  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      move(event.key === "ArrowDown" ? 1 : -1);
    } else if (event.key === "Enter") {
      acceptSearch();
      event.currentTarget.blur();
    } else if (event.key === "Escape") {
      event.preventDefault();
      setQuery("");
      event.currentTarget.blur();
    }
  }
  return (
    <label className="search">
      <Search size={13} />
      <input
        ref={searchRef}
        role="combobox"
        aria-label={t("ui.schema.find")}
        aria-controls={listId}
        aria-expanded="true"
        aria-autocomplete="list"
        aria-activedescendant={active}
        value={query}
        placeholder={t("ui.schema.find")}
        spellCheck={false}
        onChange={(event) => setQuery(event.target.value)}
        onKeyDown={onKeyDown}
      />
      {query ? (
        <button type="button" className="clear" title={t("ui.common.clear")} onClick={() => setQuery("")}>
          <X size={12} />
        </button>
      ) : <span className="kbd">/</span>}
    </label>
  );
}

function sortLabel(key: TableSort): string {
  switch (key) {
    case "size": return t("common.metric.size");
    case "rows": return t("common.metric.rows");
    case "findings": return t("ui.schema.sort_findings");
    case "name": return t("ui.schema.sort_name");
  }
}

function TableSortBar({ tables, onCompare }: Pick<TableListProps, "tables" | "onCompare">) {
  const { catalog, results, chooseSort } = tables;
  const total = catalog.rows.length;
  return (
    <div className="tl-sort">
      <span className="muted">
        {results.filtering
          ? t("ui.schema.matching", { shown: String(results.ordered.length), total: String(total) })
          : t("ui.schema.table_count", { n: total, count: String(total) })} · {bytes(catalog.databaseBytes)}
      </span>
      <span className="spacer" />
      <label className="mini-select" title={t("ui.schema.sort")}>
        <select value={results.sort} onChange={(event) => chooseSort(event.target.value)}>
          {TABLE_SORTS.map((sort) => <option key={sort} value={sort}>{sortLabel(sort)}</option>)}
        </select>
      </label>
      <button type="button" className="icon-btn" title={t("ui.schema.compare")} onClick={onCompare}>
        <GitCompareArrows size={14} />
      </button>
    </div>
  );
}

function AdvisorRow({ catalog, active, onOpen }: { catalog: TableCatalog; active: boolean; onOpen: () => void }) {
  const { toAdd, toClean } = catalog;
  return (
    <button type="button"
      id={ADVISOR_ID}
      role="option"
      aria-selected={active}
      className={`tl-row tl-advisor ${active ? "on" : ""}`}
      title={t("ui.schema.advisor_title", { key: "a" })}
      onClick={onOpen}
    >
      <Lightbulb size={13} className="tl-advisor-icon" />
      <span className="tl-name">{t("ui.common.index_advisor")}</span>
      <span className="tl-badges">
        {toAdd > 0 && <span className="tl-count medium" title={t("ui.schema.to_add", { count: String(toAdd) })}>{toAdd}</span>}
      </span>
      <span className="tl-metric">{toClean > 0 ? t("ui.schema.to_clean", { count: String(toClean) }) : toAdd > 0 ? "" : t("ui.schema.all_good")}</span>
    </button>
  );
}

function metric(row: TableMatch, sort: TableSort) {
  switch (sort) {
    case "rows": return count(row.table.rows);
    case "findings": return row.titles.length ? String(row.titles.length) : "—";
    default: return bytes(row.table.total_bytes);
  }
}

type OptionProps = {
  row: TableMatch;
  active: boolean;
  sort: TableSort;
  maxBytes: number;
  onChoose: (key: string) => void;
};

function TableOption({ row, active, sort, maxBytes, onChoose }: OptionProps) {
  const { table, titles, worst, hits } = row;
  return (
    <button type="button"
      id={rowId(row.key)}
      role="option"
      aria-selected={active}
      className={`tl-row ${active ? "on" : ""}`}
      title={`${tableLabel(table)} · ${rowCount(table.rows)} · ${bytes(table.total_bytes)}`}
      onClick={() => onChoose(row.key)}
    >
      <span className="tl-name">{highlight(table.name, hits)}</span>
      <span className="tl-badges">
        {titles.length > 0 && (
          <span className={`tl-count ${worst}`} title={titles.join("\n")}>{titles.length}</span>
        )}
        {!table.has_primary_key && table.kind !== "virtual" && (
          <span className="tl-flag" title={t("ui.common.no_primary_key")}>{t("ui.schema.no_pk")}</span>
        )}
      </span>
      <span className="tl-metric">{metric(row, sort)}</span>
      <span className="tl-size" style={{ width: `${Math.max(1.5, ((table.total_bytes ?? 0) / maxBytes) * 100)}%` }} />
    </button>
  );
}

function highlight(text: string, hits: number[]): ReactNode {
  if (!hits.length) return text;
  const set = new Set(hits);
  const out: ReactNode[] = [];
  let run = "";
  let marked = false;
  for (let i = 0; i < text.length; i++) {
    const on = set.has(i);
    if (on !== marked && run) {
      out.push(marked ? <mark key={i}>{run}</mark> : run);
      run = "";
    }
    marked = on;
    run += text[i];
  }
  if (run) out.push(marked ? <mark key="end">{run}</mark> : run);
  return out;
}
