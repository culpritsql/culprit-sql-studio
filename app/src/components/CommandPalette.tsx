import { queryLookup } from "../lib/report-workload";
import { Activity, Archive, Bookmark, Camera, CircleArrowUp, CircleDot, Database, Gauge, GitCompareArrows, Languages, ListOrdered, Moon, Plus, RefreshCw, RotateCw, Skull, SquareTerminal, Sun, Table2, TextSearch } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { engineFacts } from "../lib/engines";
import { useFocusTrap } from "../lib/focus";
import { rowCount } from "../lib/format";
import { chooseLanguage } from "../lib/language-choice";
import { languages, t, useLanguageChoice } from "../lib/i18n";
import { useTheme } from "../lib/theme";
import { EngineBadge } from "./EngineBadge";
import { isArchiveWeb } from "../lib/api";
import { currentReport, loadSaved, openArchive, showConnections, switchToConnection, useStore, type View } from "../lib/store";
import { canOpenView, connectionTarget, openEditor, openFinding, openQuery, openSchema, openView, rescanCurrent, setPalette } from "../lib/navigation";
import { queryLabel } from "../lib/query-label";
import { archiveName, archiveStore } from "./archive-names";
import { keys } from "../lib/keys";
import { tableKey, tableLabel } from "../lib/schema-model";
import { canScreenshot, screenshotWorkspace } from "../lib/screenshot";
import { checkForUpdates, installUpdate, restartToUpdate, setAutoCheck, useAutoCheck, useUpdate } from "../lib/updates";

/**
 * `rank` orders equally good matches: findings keep the report's impact order. `keywords` are matched but not shown (a
 * query's id and full text). `searched` items appear only for a typed search (the other languages).
 */
type Item = { id: string; section: string; title: string; hint?: string; keywords?: string; icon?: ReactNode; run: () => void; rank?: number; searched?: true };

/** The views the palette goes to, each with its name in the app's language. */
function views(): { view: View; title: string; icon: ReactNode }[] {
  return [
    { view: "dashboard", title: t("ui.palette.view.dashboard"), icon: <Gauge size={13} /> },
    { view: "overview", title: t("ui.palette.view.overview"), icon: <CircleDot size={13} /> },
    { view: "queries", title: t("ui.palette.view.queries"), icon: <ListOrdered size={13} /> },
    { view: "live", title: t("ui.palette.view.live"), icon: <Activity size={13} /> },
    { view: "schema", title: t("ui.palette.view.schema"), icon: <Table2 size={13} /> },
    { view: "editor", title: t("ui.palette.view.editor"), icon: <SquareTerminal size={13} /> },
    { view: "plans", title: t("ui.palette.view.plans"), icon: <GitCompareArrows size={13} /> },
    { view: "archives", title: t("ui.archives.title"), icon: <Archive size={13} /> },
    { view: "connections", title: t("ui.palette.view.connections"), icon: <Database size={13} /> },
  ];
}

const SEVERITY_COLOR: Record<string, string> = { high: "var(--high-text)", medium: "var(--medium-text)", low: "var(--low-text)" };

const icon = (node: ReactNode) => <span className="p-icon">{node}</span>;

function score(text: string, query: string): number {
  if (!query) return 1;
  const lower = text.toLowerCase();
  const q = query.toLowerCase();
  const direct = lower.indexOf(q);
  // A match at the start of a word ranks above one inside it.
  if (direct >= 0) return 100 - direct + (direct === 0 || /[\s._\-·/]/.test(lower[direct - 1] ?? "") ? 50 : 0);
  // One or two letters scattered through a title match almost everything: short queries need a real substring.
  if (q.length < 3) return 0;
  let ti = 0;
  let hits = 0;
  for (const ch of q) {
    const found = lower.indexOf(ch, ti);
    if (found < 0) return 0;
    hits += found === ti ? 2 : 1;
    ti = found + 1;
  }
  return hits;
}

/** How a match reads: 2 at the start of a word, 1 inside one, 0 for scattered letters. */
function matchTier(text: string, query: string): number {
  const lower = text.toLowerCase();
  const at = lower.indexOf(query.toLowerCase());
  if (at < 0) return 0;
  return at === 0 || /[\s._\-·/]/.test(lower[at - 1] ?? "") ? 2 : 1;
}

export function CommandPalette({ openDeadlocks }: { openDeadlocks: () => void }) {
  const connections = useStore((s) => s.connections);
  const archives = useStore((s) => s.archives);
  const target = useStore(connectionTarget);
  const active = target?.name;
  const connectionReport = useStore(currentReport);
  const report = active ? connectionReport : null;
  const saved = useStore((s) => s.saved);
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (active && saved === null) void loadSaved();
  }, [active, saved]);
  const [index, setIndex] = useState(0);
  const [theme, , setTheme] = useTheme();
  const { active: language, selected } = useLanguageChoice();
  const update = useUpdate();
  const autoCheck = useAutoCheck();
  const panel = useRef<HTMLDivElement>(null);
  useFocusTrap(panel, true, () => setPalette(false));

  const items = useMemo<Item[]>(() => {
    const close = () => setPalette(false);
    const list: Item[] = [];
    const actions = t("ui.palette.section.actions");
    const goTo = t("ui.palette.section.go_to");
    // Unsearched, the palette lists where to go, then the findings, then what to do.
    const engine = target?.engine;
    const nativeWorkspace = !isArchiveWeb();
    views().filter((item) => canOpenView(item.view, target)).forEach((v) =>
      list.push({ id: `view:${v.view}`, section: goTo, title: v.title, icon: icon(v.icon), run: () => openView(v.view) }),
    );
    if (active && engine && engineFacts(engine).abilities.deadlocks) {
      list.push({ id: "view:deadlocks", section: goTo, title: t("ui.palette.deadlocks"), hint: t("ui.palette.deadlocks_hint"), icon: icon(<Skull size={13} />), run: () => (close(), openDeadlocks()) });
    }
    report?.findings.forEach((f, rank) =>
      list.push({ id: `f:${f.id}`, section: t("ui.palette.section.findings"), title: f.title, hint: f.impact.label, rank, icon: icon(<CircleDot size={12} color={SEVERITY_COLOR[f.severity]} />), run: () => openFinding(f.id) }),
    );
    if (active) {
      list.push({ id: "rescan", section: actions, title: t("ui.palette.scan_now"), hint: keys("⌘R"), icon: icon(<RefreshCw size={13} />), run: rescanCurrent });
      list.push({ id: "new-tab", section: actions, title: t("ui.palette.new_tab"), hint: keys("⌘T"), icon: icon(<Plus size={13} />), run: () => openEditor({ kind: "new" }) });
    }
    if (nativeWorkspace && canScreenshot()) {
      list.push({ id: "screenshot", section: actions, title: t("ui.palette.screenshot"), hint: t("ui.palette.screenshot_hint"), icon: icon(<Camera size={13} />), run: () => void screenshotWorkspace() });
    }
    list.push({ id: "paste-plan", section: actions, title: t("ui.palette.open_plan"), icon: icon(<GitCompareArrows size={13} />), run: () => openView("plans") });
    const dark = theme === "dark" || (theme === "system" && window.matchMedia?.("(prefers-color-scheme: dark)").matches);
    list.push({
      id: "theme",
      section: actions,
      title: dark ? t("ui.palette.light_theme") : t("ui.palette.dark_theme"),
      icon: icon(dark ? <Sun size={13} /> : <Moon size={13} />),
      run: () => (setTheme(dark ? "light" : "dark"), close()),
    });
    for (const l of languages().filter((l) => l.code !== selected)) {
      list.push({ id: `language-${l.code}`, section: actions, title: t("ui.palette.show_in", { language: l.name }), hint: l.englishName, icon: icon(<Languages size={13} />), run: () => (chooseLanguage(l.code), close()), searched: true });
    }
    if (nativeWorkspace) {
      if (update.status === "available" || update.status === "failed") {
        list.push({ id: "update-install", section: actions, title: t("ui.palette.update", { version: update.info.version }), icon: icon(<CircleArrowUp size={13} />), run: () => (close(), void installUpdate()) });
      } else if (update.status === "ready") {
        list.push({ id: "update-restart", section: actions, title: t("ui.palette.restart_to_update", { version: update.info.version }), icon: icon(<RotateCw size={13} />), run: () => void restartToUpdate() });
      } else {
        list.push({ id: "update-check", section: actions, title: t("ui.palette.check_updates"), icon: icon(<CircleArrowUp size={13} />), run: () => (close(), void checkForUpdates(true)) });
      }
      list.push({
        id: "update-auto",
        section: actions,
        title: autoCheck ? t("ui.palette.stop_daily_check") : t("ui.palette.daily_check"),
        hint: autoCheck ? t("ui.palette.on") : t("ui.palette.off"),
        icon: icon(<CircleArrowUp size={13} />),
        run: () => (setAutoCheck(!autoCheck), close()),
      });
      list.push({ id: "new", section: actions, title: t("ui.palette.add_connection"), icon: icon(<Plus size={13} />), run: () => showConnections("new") });
    }
    if (active) saved?.forEach((q) => {
      const hint = q.connection ? t("ui.palette.saved_query_on", { connection: q.connection }) : t("ui.palette.saved_query");
      list.push({ id: `s:${q.name}`, section: t("ui.palette.section.saved"), title: t("ui.palette.run_saved", { name: q.name }), hint, icon: icon(<Bookmark size={13} />), run: () => openEditor({ kind: "saved", name: q.name, run: true }) });
    });
    if (nativeWorkspace) connections.forEach((c) =>
      list.push({ id: `c:${c.name}`, section: t("ui.palette.section.connections"), title: c.name, hint: c.display, icon: <EngineBadge engine={c.engine} environment={c.environment} product={c.last_report?.product} decorative />, run: () => (close(), switchToConnection(c.name)) }),
    );
    archives?.forEach((archive) =>
      list.push({ id: `a:${JSON.stringify(archive.reference)}`, section: t("ui.archives.title"), title: archiveName(archive.reference.name), hint: archiveStore(archive), icon: icon(<Archive size={13} />), run: () => openArchive(archive.reference) }),
    );
    report?.snapshot.tables.forEach((table) =>
      list.push({
        id: `t:${tableKey(table)}`,
        section: t("ui.palette.section.tables"),
        title: tableLabel(table),
        hint: table.rows != null ? rowCount(table.rows) : t("ui.palette.table"),
        icon: icon(<Table2 size={13} />),
        run: () => openSchema({ kind: "table", key: tableKey(table) }),
      }),
    );
    const queries = report?.snapshot.workload?.queries;
    const byId = queryLookup(queries);
    queries?.forEach((q) => {
      if (!byId(q.id)) return;
      // Named as people read a statement; its id and full text still match a search.
      list.push({ id: `q:${q.id}`, section: t("ui.palette.section.queries"), title: queryLabel(q) ?? t("ui.palette.query", { id: q.id }), keywords: `${q.id} ${q.text}`, icon: icon(<TextSearch size={13} />), run: () => openQuery(q.id) });
    });
    return list;
  }, [connections, archives, report, active, target, saved, theme, setTheme, update, autoCheck, language, selected, openDeadlocks]);

  const results = useMemo(() => {
    const scored = items
      .filter((item) => query || !item.searched)
      .map((item) => {
        const text = `${item.title} ${item.hint ?? ""} ${item.keywords ?? ""}`;
        return { item, s: score(text, query), tier: query ? matchTier(text, query) : 0 };
      })
      .filter((x) => x.s > 0);
    if (!query) return scored.slice(0, 60).map((x) => x.item);
    // Word matches first; among them the most important finding (the report's order) before the earliest match, so
    // "orders" lists the slow update of orders before a minor index on it.
    scored.sort((a, b) => b.tier - a.tier || (a.item.rank ?? 0) - (b.item.rank ?? 0) || b.s - a.s);
    const sections = [...new Set(scored.map((x) => x.item.section))];
    return sections.flatMap((section) => scored.filter((x) => x.item.section === section).slice(0, 8)).map((x) => x.item);
  }, [items, query]);

  const choose = (i: number) => results[i]?.run();

  return (
    <div className="palette-backdrop" onMouseDown={() => setPalette(false)}>
      <div ref={panel} className="palette" role="dialog" aria-modal="true" aria-label={t("ui.palette.label")}
        onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key !== "Escape") return;
          e.preventDefault();
          e.stopPropagation();
          setPalette(false);
        }}>
        <input
          autoFocus
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-results"
          aria-autocomplete="list"
          aria-activedescendant={results[index] ? `palette-item-${index}` : undefined}
          aria-label={t("ui.palette.search_label")}
          value={query}
          placeholder={t("ui.palette.search")}
          onChange={(e) => {
            setQuery(e.target.value);
            setIndex(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setIndex((i) => Math.min(results.length - 1, i + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setIndex((i) => Math.max(0, i - 1));
            } else if (e.key === "Enter") {
              e.preventDefault();
              choose(index);
            }
          }}
        />
        <div className="results" id="palette-results" role="listbox" aria-label={t("ui.palette.results")}>
          {results.map((item, i) => (
            <div key={item.id} role="presentation">
              {(i === 0 || results[i - 1]?.section !== item.section) && (
                <div className="section eyebrow" role="presentation">
                  {item.section}
                </div>
              )}
              <button type="button"
                id={`palette-item-${i}`}
                role="option"
                aria-selected={i === index}
                tabIndex={-1}
                className={`item ${i === index ? "on" : ""}`}
                onMouseEnter={() => setIndex(i)}
                onClick={() => choose(i)}
              >
                {item.icon}
                <span className="t">{item.title}</span>
                {item.hint && <span className="k">{item.hint}</span>}
              </button>
            </div>
          ))}
          {results.length === 0 && <div className="muted" style={{ padding: 12 }}>{t("ui.palette.no_matches")}</div>}
        </div>
        <div className="palette-foot" aria-hidden="true">
          <span>
            <span className="kbd">↑</span>
            <span className="kbd">↓</span> {t("ui.common.keys.move")}
          </span>
          <span>
            <span className="kbd">↵</span> {t("ui.common.keys.open")}
          </span>
          <span>
            <span className="kbd">esc</span> {t("ui.common.keys.close")}
          </span>
        </div>
      </div>
    </div>
  );
}
