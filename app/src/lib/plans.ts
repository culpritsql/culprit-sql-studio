import { useSyncExternalStore } from "react";
import type { QueryStat } from "./report-workload";
import type { Plan } from "../gen/Plan";
import type { DatabaseProduct } from "../gen/DatabaseProduct";
import { hostApi, errorMessage, type ApiError } from "./api";
import { admittedAdapters } from "./engine-adapters";
import * as clipboardHints from "./providers/plan-paste";
import { engineFacts, ENGINES, PRODUCTS } from "./engines";
import { t } from "./i18n";
import { planForFile } from "./plan-file";
import { planSamples } from "./plan-samples";
import { LatestRequest } from "./requests";
import { savedConnectionTarget, type SavedConnectionTarget } from "./saved-target";
import { toast } from "./store";
import { openView } from "./navigation";

/** A plan opened in the Plans view: pasted, read from a file, or sent from a query. Kept for the session only. */
export type LoadedPlan = {
  id: string;
  name: string;
  /** Where it came from, shown under the name: a file name, "Pasted", "mssql-demo · query 7". */
  origin: string;
  plan: Plan;
  /** Measurements from the scan this plan was opened from; a later scan must not change its explanation. */
  query?: QueryStat;
  /** The scan the plan came from, when it came from one: scenarios read that scan's statistics, and exports can fetch
   * the plan's original text (.sqlplan). */
  source?: PlanSource;
  /** The connection endpoint that was on screen when this plan was opened from a scan. */
  target?: SavedConnectionTarget;
  /** Present only for a plan selected from a recorded workload row. */
  comparisonSource?: PlanSource;
};

export type PlanSource = { connection: string; reportId: string; queryId: string; planId: string | null };

export type PlansState = {
  items: LoadedPlan[];
  selected: string | null;
  mode: "single" | "compare";
  a: string | null;
  b: string | null;
  busy: boolean;
  error: ApiError | null;
};

let state: PlansState = { items: [], selected: null, mode: "single", a: null, b: null, busy: false, error: null };
const listeners = new Set<() => void>();
let counter = 0;
const sampleRequest = new LatestRequest();

export function getPlans(): PlansState {
  return state;
}

function update(patch: Partial<PlansState>): void {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

export function usePlans<T>(select: (s: PlansState) => T): T {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => select(state),
  );
}

/** Add a plan and show it. The same plan object sent twice (e.g. "Open in Plans" again) is not duplicated. */
export function addPlan(
  plan: Plan,
  name: string,
  origin: string,
  options: { show?: boolean; source?: PlanSource; target?: SavedConnectionTarget; comparisonSource?: PlanSource; query?: QueryStat } = {},
): string {
  sampleRequest.invalidate();
  const existing = state.items.find((p) => p.plan === plan && p.source?.connection === options.source?.connection
    && p.source?.reportId === options.source?.reportId && p.source?.queryId === options.source?.queryId
    && p.source?.planId === options.source?.planId);
  const id = existing?.id ?? `p${++counter}`;
  if (!existing) {
    update({
      items: [
        ...state.items,
        {
          id,
          name,
          origin,
          plan,
          source: options.source && { ...options.source },
          target: options.target && savedConnectionTarget(options.target),
          comparisonSource: options.comparisonSource && { ...options.comparisonSource },
          query: options.query && structuredClone(options.query),
        },
      ],
    });
  }
  if (options.show ?? true) {
    update({ selected: id, mode: "single", error: null });
    openView("plans");
  }
  return id;
}

export function dismissError(): void {
  update({ error: null });
}

export function selectPlan(id: string): void {
  update({ selected: id, mode: state.mode === "compare" ? "single" : state.mode });
}

export function removePlan(id: string): void {
  const items = state.items.filter((p) => p.id !== id);
  const fallback = items[items.length - 1]?.id ?? null;
  update({
    items,
    selected: state.selected === id ? fallback : state.selected,
    a: state.a === id ? null : state.a,
    b: state.b === id ? null : state.b,
    mode: items.length < 2 ? "single" : state.mode,
  });
}

export function setMode(mode: "single" | "compare"): void {
  if (mode === "compare") {
    const ids = state.items.map((p) => p.id);
    const a = state.a && ids.includes(state.a) ? state.a : ids.find((id) => id !== state.selected) ?? ids[0] ?? null;
    const b = state.b && ids.includes(state.b) && state.b !== a ? state.b : ids.find((id) => id !== a) ?? null;
    update({ mode, a, b });
  } else {
    update({ mode });
  }
}

export function setSide(side: "a" | "b", id: string): void {
  update(side === "a" ? { a: id } : { b: id });
}

export function swapSides(): void {
  update({ a: state.b, b: state.a });
}

/** Open two plans side by side (from Queries' plan variants). */
type Side = { plan: Plan; name: string; origin: string; source?: PlanSource; target?: SavedConnectionTarget; comparisonSource?: PlanSource; query?: QueryStat };

export function compare(a: Side, b: Side): void {
  const idA = addPlan(a.plan, a.name, a.origin, { ...a, show: false });
  const idB = addPlan(b.plan, b.name, b.origin, { ...b, show: false });
  update({ mode: "compare", a: idA, b: idB, selected: idB, error: null });
  openView("plans");
}

/** Parse pasted or file text into a plan and show it; errors stay in the Plans view. */
export async function importText(text: string, name: string, origin: string): Promise<boolean> {
  sampleRequest.invalidate();
  update({ busy: true, error: null });
  openView("plans");
  try {
    const plan = await (await hostApi()).parsePlan(text);
    addPlan(plan, name, origin);
    update({ busy: false });
    return true;
  } catch (e) {
    update({ busy: false, error: errorMessage(e) });
    return false;
  }
}

const planFileExtensions = () => new Set([
  ...ENGINES.flatMap((engine) => {
    const extension = engineFacts(engine).native_plan_extension;
    return extension ? [extension] : [];
  }),
  "json", "txt", "xml",
]);

export function planFileAccept(): string {
  return [...planFileExtensions()].map((extension) => `.${extension}`).join(",");
}

function planFileName(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot >= 0 && planFileExtensions().has(name.slice(dot + 1).toLowerCase()) ? name.slice(0, dot) : name;
}

/** Read a plan file: UTF-8, or UTF-16 with a byte-order mark (SSMS saves .sqlplan that way). */
export async function importFile(file: File): Promise<boolean> {
  if (file.size > 64 * 1024 * 1024) {
    update({ error: { code: "invalid_input", message: t("ui.plans.file_too_large", { file: file.name }), hint: null } });
    openView("plans");
    return false;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
  const text = new TextDecoder(encoding).decode(bytes);
  return importText(text, planFileName(file.name), file.name);
}

function editable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || target.closest("input, textarea, [contenteditable], .cm-editor") !== null;
}

/** Clipboard hints decide when to offer a paste. Only the admitted parser accepts a plan. */
export function looksLikePlan(text: string): boolean {
  const trimmed = text.trimStart();
  for (const matches of admittedAdapters(clipboardHints)) {
    if (matches(trimmed)) return true;
  }
  return false;
}

/** ⌘V anywhere outside a text field: a plan opens in the Plans view. In the Plans view any paste is tried. */
export function installPlanPaste(currentView: () => string): () => void {
  const onPaste = (e: ClipboardEvent) => {
    if (editable(e.target)) return;
    const text = e.clipboardData?.getData("text/plain") ?? "";
    if (!text.trim()) return;
    if (currentView() !== "plans" && !looksLikePlan(text)) return;
    e.preventDefault();
    importText(text, t("ui.plans.pasted_name", { number: String(state.items.length + 1) }), t("ui.plans.pasted_origin"));
  };
  window.addEventListener("paste", onPaste);
  return () => window.removeEventListener("paste", onPaste);
}

/** The plan's own text when it was imported (so .sqlplan opens in SSMS again), else Culprit's JSON. */
export function exportable(item: LoadedPlan, format: "original" | "json" = "original"): { name: string; contents: string; native: boolean } {
  const raw = item.plan.raw;
  const base = item.name.replace(/[^\w .-]+/g, "-").slice(0, 70) || "plan";
  if (raw && format === "original") {
    const trimmed = raw.trimStart();
    const ext = engineFacts(item.plan.engine).native_plan_extension ?? (trimmed.startsWith("{") || trimmed.startsWith("[") ? "json" : "txt");
    return { name: `${base}.${ext}`, contents: raw, native: true };
  }
  return { name: `${base}.plan.json`, contents: JSON.stringify(planForFile(item.plan), null, 2), native: false };
}

export async function savePlan(item: LoadedPlan, asJson: boolean): Promise<void> {
  const file = exportable(item, asJson ? "json" : "original");
  try {
    const where = await (await hostApi()).saveFile(file.name, file.contents);
    toast(where.includes("/") || where.includes("\\") ? t("ui.plans.saved_to", { path: where.split(/[\\/]/).slice(-2).join("/") }) : t("ui.common.saved_file", { file: where }));
  } catch (e) {
    toast(errorMessage(e).message);
  }
}

/** Every product must have a captured comparison; backend and consumer tests enforce catalog parity. */
export const SAMPLES = PRODUCTS;

/** Compare two sample plans captured on the demo databases (a seek that became a scan), to see what Plans does. */
export async function trySample(product: DatabaseProduct): Promise<void> {
  const current = sampleRequest.start();
  update({ busy: true, error: null });
  try {
    const sample = (await planSamples()).find((sample) => sample.product === product);
    if (!current()) return;
    if (!sample) throw new Error(t("ui.plans.sample_missing"));
    const origin = t("ui.plans.sample_origin", { product: PRODUCTS.find((p) => p.id === product)?.label ?? product });
    compare({ plan: sample.plans[0], name: sample.names[0], origin }, { plan: sample.plans[1], name: sample.names[1], origin });
    update({ busy: false });
  } catch (error) {
    if (current()) update({ busy: false, error: errorMessage(error) });
  }
}
