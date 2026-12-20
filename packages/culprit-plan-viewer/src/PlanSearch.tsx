import { ChevronDown, ChevronUp, Search, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useViewer } from "./host.js";
import type { operatorTree } from "./operator-tree.js";
import type { ViewerNode } from "./viewer-plan.js";

type Tree = ReturnType<typeof operatorTree>;

function nodeMatchesQuery(n: ViewerNode, q: string): boolean {
  const hay = `${n.op} ${n.object ?? ""} ${n.index ?? ""} ${n.detail ?? ""} ${n.predicate ?? ""} ${n.seek_predicate ?? ""}`.toLowerCase();
  return hay.includes(q);
}

export function usePlanSearch({ nodes }: Tree) {
  const [searchText, setSearchText] = useState("");
  const trimmedSearch = searchText.trim().toLowerCase();
  const matchedIds = useMemo(() => {
    if (!trimmedSearch) return [];
    return nodes.filter((n) => nodeMatchesQuery(n, trimmedSearch)).map((n) => n.id);
  }, [nodes, trimmedSearch]);
  const matchedSet = useMemo(() => new Set(matchedIds), [matchedIds]);
  return { searchText, setSearchText, trimmedSearch, matchedIds, matchedSet };
}

/** Keep an operator expanded after clearing the search so users can continue inspecting its branch. */
export function useExpandedPaths(tree: Tree, matches: number[], initial: () => Set<number>) {
  const [expanded, setExpanded] = useState(initial);
  useEffect(() => {
    if (!matches.length) return;
    const paths = tree.pathsTo(matches);
    setExpanded((prev) => new Set([...prev, ...paths]));
  }, [matches, tree]);
  return [expanded, setExpanded] as const;
}

export function PlanSearch({ search, selected, onSelect, onClose }: {
  search: ReturnType<typeof usePlanSearch>;
  selected: number | null;
  onSelect: (id: number) => void;
  onClose?: () => void;
}) {
  const { t } = useViewer();
  const { searchText, setSearchText, trimmedSearch, matchedIds } = search;
  const current = selected == null ? -1 : matchedIds.indexOf(selected);
  const matchCursor = Math.max(0, current);
  const stepMatch = (delta: 1 | -1) => {
    const count = matchedIds.length;
    if (!count) return;
    // Before the first selection, Enter goes to the first match and Shift+Enter to the last.
    const from = current < 0 && delta < 0 ? 0 : current;
    const id = matchedIds[(from + delta + count) % count];
    if (id != null) onSelect(id);
  };
  return (
    <div className="search plan-search">
      <Search size={12} />
      <input
        value={searchText}
        aria-label={t("ui.plan_diagram.search_placeholder")}
        placeholder={t("ui.plan_diagram.search_placeholder")}
        autoFocus={Boolean(onClose)}
        onChange={(e) => setSearchText(e.target.value)}
        onBlur={() => {
          if (!searchText.trim()) onClose?.();
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            stepMatch(e.shiftKey ? -1 : 1);
          } else if (e.key === "Escape" && (searchText || onClose)) {
            e.preventDefault();
            if (searchText) setSearchText("");
            else onClose?.();
          }
        }}
      />
      {trimmedSearch && (
        <>
          <span className="plan-search-count num" aria-live="polite">
            {matchedIds.length > 0
              ? t("ui.plan_diagram.search_matches", { current: String(matchCursor + 1), total: String(matchedIds.length) })
              : t("ui.plan_diagram.search_none")}
          </span>
          {matchedIds.length > 1 && (
            <>
              <button type="button" className="plan-search-btn" title={t("ui.plan_diagram.search_prev")} aria-label={t("ui.plan_diagram.search_prev")} onClick={() => stepMatch(-1)}>
                <ChevronUp size={12} />
              </button>
              <button type="button" className="plan-search-btn" title={t("ui.plan_diagram.search_next")} aria-label={t("ui.plan_diagram.search_next")} onClick={() => stepMatch(1)}>
                <ChevronDown size={12} />
              </button>
            </>
          )}
          <button type="button" className="plan-search-btn" title={t("ui.plan_diagram.search_clear")} aria-label={t("ui.plan_diagram.search_clear")} onClick={() => setSearchText("")}>
            <X size={12} />
          </button>
        </>
      )}
    </div>
  );
}
