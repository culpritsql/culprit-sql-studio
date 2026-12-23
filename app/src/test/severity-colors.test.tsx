// The checks decide what is a problem. The app shows every measurement, and colors it only by the finding about it.
import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { TableSignalFacts } from "../components/BeyondTime";
import { CleanupRow } from "../components/IndexAdvisor";
import type { Finding } from "../gen/Finding";
import type { FindingFacts } from "../gen/FindingFacts";
import type { IndexCleanup } from "../gen/IndexCleanup";
import type { Report } from "../gen/Report";
import type { Severity } from "../gen/Severity";
import type { TableStat } from "../gen/TableStat";
import { Header } from "../views/schema-table/Header";
import { partial } from "./fixtures";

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
