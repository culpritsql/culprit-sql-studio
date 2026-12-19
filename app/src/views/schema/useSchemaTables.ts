import { useCallback, useEffect, useMemo, useState } from "react";
import type { Report } from "../../gen/Report";
import { useHotkeys } from "../../lib/hotkeys";
import { takeSchemaRequest } from "../../lib/navigation";
import { remember, rememberedChoice } from "../../lib/prefs";
import { useStore } from "../../lib/store";
import { TABLE_SORTS, type TableSort, stepTable, tableCatalog, tableResults, tableSelection } from "./table-list";

const SORT_KEY = "culprit.schema.sort";

/** Selection outlives the list pane, including while it is collapsed or comparing environments. */
export function useSchemaTables(report: Report) {
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState(() => rememberedChoice<TableSort>(SORT_KEY, "size", TABLE_SORTS));
  const [selected, setSelected] = useState<string | null>(null);
  const wanted = useStore((state) => state.schemaRequest);
  const [advising, setAdvising] = useState(wanted?.kind === "advisor");
  const catalog = useMemo(() => tableCatalog(report), [report, report.snapshot.tables, report.findings]);
  const results = useMemo(() => tableResults(catalog, query, sort), [catalog, query, sort]);
  const { current, visibleIndex } = tableSelection(catalog, results, selected);

  function chooseSort(value: string) {
    const choice = TABLE_SORTS.find((option) => option === value);
    if (!choice) return;
    setSort(choice);
    remember(SORT_KEY, choice);
  }

  const chooseTable = useCallback((key: string) => {
    setSelected(key);
    setAdvising(false);
  }, []);

  // Links from the advisor, relations and other views can target tables outside the current filter.
  const openTable = useCallback((key: string) => {
    setQuery("");
    chooseTable(key);
  }, [chooseTable]);

  useEffect(() => {
    if (!wanted || !takeSchemaRequest(wanted)) return;
    if (wanted.kind === "advisor") setAdvising(true);
    else openTable(wanted.key);
  }, [wanted, openTable]);

  function move(direction: 1 | -1) {
    const key = stepTable(results, visibleIndex, direction);
    if (key !== undefined) chooseTable(key);
  }

  function acceptSearch() {
    const first = results.ordered[0];
    if (visibleIndex < 0 && first) setSelected(first.key);
  }

  const showAdvisor = () => setAdvising(true);
  // The advisor owns these movement keys while it is open.
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    ArrowDown: () => move(1),
    ArrowUp: () => move(-1),
  }, !advising);
  useHotkeys({
    a: showAdvisor,
    ...(advising ? { Escape: () => setAdvising(false) } : {}),
  });

  return {
    catalog, results, current, advising, activeKey: results.ordered[visibleIndex]?.key,
    setQuery, chooseSort, chooseTable, openTable, acceptSearch, move, showAdvisor,
  };
}

export type SchemaTables = ReturnType<typeof useSchemaTables>;
