import { querySummary } from "./query-summary";

/** What a statement can be named from: its text and, where the source knows them, its object and write target. */
export type QueryLabelSource = {
  text?: string | null;
  object_name?: string | null;
  resolved_write_target?: string | null;
};

/**
 * A statement's name in parts: the verb, the table it reads or writes and its key predicate; a statement without a table
 * keeps the words after its verb (`DISCARD ALL` → verb `DISCARD`, rest `ALL`), so the verb is never said twice.
 */
export type QueryLabelParts = { verb: string; target: string | null; predicate: string | null; rest: string | null };

const MAX_REST = 56;
const MAX_LABEL = 80;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** The statement on one line, comments out. */
function line(text: string): string {
  return text
    .replace(/--[^\n]*/g, " ")
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function cut(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text;
}

/** Null when there is no statement text to name it by. */
export function queryLabelParts(query: QueryLabelSource): QueryLabelParts | null {
  const text = query.text?.trim();
  if (!text) return null;
  const summary = querySummary(text, query.object_name, query.resolved_write_target);
  if (summary.target || summary.predicate) return { ...summary, rest: null };
  const flat = line(text);
  const verb = new RegExp(`\\b${escapeRegExp(summary.verb).replace(/\s+/g, "\\s+")}\\b`, "i").exec(flat);
  const rest = verb ? flat.slice(verb.index + verb[0].length).trim() : summary.verb === "SQL" ? flat : "";
  return { ...summary, rest: rest ? cut(rest, MAX_REST) : null };
}

/**
 * A statement as people name it: "SELECT orders · customer_id = $1", "UPDATE STATISTICS orders", "DISCARD ALL". Null
 * without statement text; then show its id as an `<Id>` chip. Database text: render it as text only. With
 * `predicate: false` it is the verb and table alone ("SELECT orders"), free of the statement's values.
 */
export function queryLabel(query: QueryLabelSource, { predicate = true }: { predicate?: boolean } = {}): string | null {
  const parts = queryLabelParts(query);
  if (!parts) return null;
  // Without its predicate a name carries no values: string literals in a tableless statement are masked too, so it
  // can name a plan that is shared with its values redacted.
  const rest = predicate ? parts.rest : parts.rest?.replace(/'(?:[^']|'')*'?/g, "'…'") ?? null;
  const head = [parts.verb, parts.target ?? rest].filter(Boolean).join(" ");
  return cut(predicate && parts.predicate ? `${head} · ${parts.predicate}` : head, MAX_LABEL);
}
