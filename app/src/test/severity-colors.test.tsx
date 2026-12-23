// The checks decide what is a problem. The app shows every measurement, and colors it only by the finding about it.
import { expect, test } from "bun:test";
import { ExtendedEventsViewer, PlanObjects, type ExtendedEventsBatch } from "@culpritsql/plan-viewer";
import { renderToStaticMarkup } from "react-dom/server";
import plans from "../../../fixtures/plan-view.sample.json";
import { TableSignalFacts } from "../components/BeyondTime";
import { CleanupRow } from "../components/IndexAdvisor";
import type { Finding } from "../gen/Finding";
import type { FindingFacts } from "../gen/FindingFacts";
import type { ForeignKey } from "../gen/ForeignKey";
import type { IndexCleanup } from "../gen/IndexCleanup";
import type { Plan } from "../gen/Plan";
import type { Report } from "../gen/Report";
import type { Severity } from "../gen/Severity";
import type { TableStat } from "../gen/TableStat";
import { relations } from "../lib/schema-model";
import { Header } from "../views/schema-table/Header";
import { Relations } from "../views/schema-table/Relations";
import { fromRust, partial } from "./fixtures";

const orders = partial<TableStat>({ schema: "shop", name: "orders", kind: "table", rows: 1_000_000, has_primary_key: true });
const named = { schema: "shop", table: "orders" };

function finding(severity: Severity, facts: Partial<FindingFacts>, table = named): Finding {
  return partial<Finding>({
    id: "f", check: "any", severity, title: "A finding", inactive: false, queries: [], metrics: [],
    actionability: severity === "low" ? "optional-improvement" : "needs-attention",
    subject: { kind: "table", name: `${table.schema}.${table.table}` },
    facts: { ...facts, catalog_refs: [{ kind: "table", ...table }, ...(facts.catalog_refs ?? [])] },
  });
}

function report(findings: Finding[], table = orders): Report {
  return partial<Report>({ findings, sections: [], snapshot: {
    server: { engine: "mssql" }, tables: [table], indexes: [], statistics: [], sources: [],
    constraints: [{ schema: "shop", table: "orders", name: "fk_customer" }],
  } });
}

/** The classes of the element that says `text`. */
function classesOf(html: string, text: string): string {
  const found = [...html.matchAll(/<(\w+) class="([^"]*)"[^>]*>([^<]*)/g)].filter((match) => match[3] === text);
  expect(found.map((match) => match[3])).toEqual([text]);
  return found[0]![2]!;
}

const header = (table: TableStat, findings: Finding[]) =>
  renderToStaticMarkup(<Header report={report(findings, table)} table={table} findings={findings} />);

test("a table's dead rows are always said, and amber only when a finding calls for attention", () => {
  const facts = { cause: "dead-rows" } as const;
  const many = { ...orders, dead_rows: 900_000 };
  expect(classesOf(header(many, []), "900K dead rows")).toBe("tag");
  expect(classesOf(header(many, [finding("low", facts)]), "900K dead rows")).toBe("tag");
  expect(classesOf(header(many, [finding("high", facts, { ...named, table: "lines" })]), "900K dead rows")).toBe("tag");
  // The engine's own vacuum threshold can call for attention at a share that looks small.
  expect(classesOf(header({ ...orders, dead_rows: 1 }, [finding("medium", facts)]), "1 dead row")).toBe("tag medium");
  expect(header({ ...orders, dead_rows: 0 }, [])).not.toContain("dead row");
});

test("a heap and a missing primary key are facts until a finding calls for attention", () => {
  const heap = { ...orders, is_heap: true, has_primary_key: false };
  const heapFinding = (severity: Severity) => finding(severity, { refine_role: "heap-table" });
  for (const findings of [[], [heapFinding("low")]]) {
    expect(classesOf(header(heap, findings), "No clustered index")).toBe("tag");
    expect(classesOf(header(heap, findings), "No primary key")).toBe("tag");
  }
  expect(classesOf(header(heap, [heapFinding("medium")]), "No clustered index")).toBe("tag medium");
  expect(classesOf(header(heap, [heapFinding("medium")]), "No primary key")).toBe("tag");
});

test("constraints that aren't trusted are always said, and warn only when a finding calls for attention", () => {
  const facts = { catalog_refs: [{ kind: "constraint" as const, ...named, name: "fk_customer" }] };
  const fact = (findings: Finding[]) => {
    const html = renderToStaticMarkup(<TableSignalFacts report={report(findings)} table={orders} />);
    expect(html).toContain("fk_customer");
    return html.includes('class="fact warn"');
  };
  expect(fact([])).toBe(false);
  expect(fact([finding("low", facts)])).toBe(false);
  expect(fact([finding("medium", facts)])).toBe(true);
});

test("a foreign key without an index warns only when a finding about that key calls for attention", () => {
  const key = (name: string): ForeignKey => ({ ...named, name, columns: [name], ref_schema: "shop", ref_table: "customers", ref_columns: ["id"] });
  const tags = (findings: Finding[]) => {
    const value = report(findings);
    value.snapshot.foreign_keys = [key("buyer"), key("payer")];
    value.summary = partial<Report["summary"]>({ foreign_key_indexes: ["buyer", "payer"].map((name) => ({ ...named, name, indexed: false })) });
    const html = renderToStaticMarkup(<Relations links={relations(value, orders)} onOpenTable={() => {}} />);
    return [...html.matchAll(/<span class="([^"]*)"[^>]*>not indexed</g)].map((match) => match[1]);
  };
  const facts = { refine_role: "unindexed-foreign-key" as const, catalog_refs: [{ kind: "foreign-key" as const, ...named, name: "buyer" }] };
  expect(tags([])).toEqual(["tag", "tag"]);
  expect(tags([finding("low", facts)])).toEqual(["tag", "tag"]);
  expect(tags([finding("medium", facts)])).toEqual(["tag medium", "tag"]);
  // Another finding on the same key says nothing about its index.
  expect(tags([finding("high", { catalog_refs: facts.catalog_refs })])).toEqual(["tag", "tag"]);
});

const severities = ["low", "medium", "high"] as const;

test("an index to clean up shows its finding's severity, whatever kind of cleanup it is", () => {
  const row = (kind: IndexCleanup["kind"], finding_id: string | null) => renderToStaticMarkup(
    <CleanupRow
      c={partial<IndexCleanup>({ ...named, kind, finding_id, index: "ix", other: null, other_keys: [], keys: ["a"], caveats: [], size_bytes: 8_000_000 })}
      findings={severities.map((severity) => ({ ...finding(severity, {}), id: severity }))}
      focused={false} expanded={false} onFocus={() => {}} onToggle={() => {}} onCopy={() => {}} onFinding={() => {}} onTable={null}
    />,
  );
  for (const [kind, label] of [["duplicate", "Duplicate"], ["unused", "Unused"], ["prefix", "Covered"], ["overlap", "Overlaps"]] as const) {
    for (const unlinked of [null, "gone"]) expect(classesOf(row(kind, unlinked), label)).toBe("ia-pill");
    for (const severity of severities) expect(classesOf(row(kind, severity), label)).toBe(`ia-pill ${severity}`);
  }
});

test("a plan's cache hit share is a plain number: the ratio alone establishes nothing", () => {
  const plan = fromRust<Plan>(plans.find(({ name }) => name === "small-scan")!.plan);
  for (const [physical_reads, share] of [[95, "5%"], [5, "95%"]] as const) {
    const scan = plan.root.object ? plan.root : plan.root.children.find((node) => node.object)!;
    scan.runtime = partial<NonNullable<typeof scan.runtime>>({ logical_reads: 100, physical_reads });
    expect(renderToStaticMarkup(<PlanObjects plan={plan} selectedId={null} onSelect={() => {}} />)).toContain(`<td class="r num">${share}</td>`);
  }
});

test("a table read without an index is said in gray: the plan's insights judge scans", () => {
  const plan = fromRust<Plan>(plans.find(({ name }) => name === "small-scan")!.plan);
  expect(classesOf(renderToStaticMarkup(<PlanObjects plan={plan} selectedId={null} onSelect={() => {}} />), "table scan")).toBe("tag");
});

test("an imported error event says its severity and leaves the grading to the checks", () => {
  const badge = (number: number, severity: number) => {
    const html = renderToStaticMarkup(<ExtendedEventsViewer batch={partial<ExtendedEventsBatch>({
      format: "xel", records_examined: 1, deadlocks: [], locations: [], issues: [], stopped: null,
      records: [{ position: 0, kind: { event: "error-reported", number, severity, state: 1, intercepted: null, user_defined: null }, statement: { state: "unavailable", reason: "not-collected" } }],
    })} />);
    const [, classes, text] = html.match(/<span class="(xe-kind-pill[^"]*)">.*?([^<>]*)<\/span>/)!;
    expect(text).toContain(String(severity));
    return classes!;
  };
  // Severity 16 is what RAISERROR usually sends; error 1205 (severity 13) names a deadlock victim.
  expect(badge(50_000, 16)).toBe(badge(1205, 13));
});
