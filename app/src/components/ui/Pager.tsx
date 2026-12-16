import { useState } from "react";
import { digits } from "../../lib/format";
import { t } from "../../lib/i18n";
import "./pager.css";

/** How many entries a paged list shows at once. */
export const PAGE_SIZE = 10;

/**
 * One page of `items` and the props for its `Pager`. A page past the end (the list shrank) starts over at the first.
 */
export function usePage<Item>(items: readonly Item[], size = PAGE_SIZE) {
  const [requested, setFirst] = useState(0);
  const first = requested < items.length ? requested : 0;
  return {
    first,
    shown: items.slice(first, first + size),
    pager: { first, total: items.length, size, onPage: setFirst },
  };
}

/** Previous · "11–20 of 37" · Next, under a paged list; nothing when everything fits on one page. */
export function Pager({ first, total, size = PAGE_SIZE, onPage }: {
  /** Index of the first entry shown. */
  first: number;
  total: number;
  size?: number;
  /** Called with the index of the first entry of the page to show. */
  onPage: (first: number) => void;
}) {
  if (total <= size) return null;
  const last = Math.min(first + size, total);
  return (
    <nav className="pager">
      <button type="button" className="btn ghost small" disabled={first === 0} onClick={() => onPage(Math.max(0, first - size))}>
        {t("ui.common.previous")}
      </button>
      <span className="pager-range">
        {t("ui.termination_history.page", { first: digits(String(first + 1)), last: digits(String(last)), total: digits(String(total)) })}
      </span>
      <button type="button" className="btn ghost small" disabled={last >= total} onClick={() => onPage(first + size)}>
        {t("ui.common.next")}
      </button>
    </nav>
  );
}
