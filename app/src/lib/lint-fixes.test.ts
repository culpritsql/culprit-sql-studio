import { expect, test } from "bun:test";
import type { Engine } from "../gen/Engine";
import type { Finding } from "../gen/Finding";
import { partial } from "../test/fixtures";
import { allLintFixes, lintFix, type TextChange } from "./lint-fixes";

const doc = `ALTER TABLE public.orders
  ADD CONSTRAINT fk_customer FOREIGN KEY (customer_id) REFERENCES customers(id);
CREATE INDEX idx_lines_order ON public.lines (order_id);`;

const blockingIndex = partial<Finding>({
  id: "sql-lint:index-without-concurrently:public.lines",
  summary: "The statement `CREATE INDEX idx_lines_order ON public.lines (order_id)` builds an index without `CONCURRENTLY`.",
  subject: { kind: "table", name: "public.lines" },
  facts: { statement: { sql: doc.slice(doc.indexOf("CREATE INDEX")), start: doc.indexOf("CREATE INDEX"), end: doc.length, line: 3 } },
  fix: { sql: "CREATE INDEX CONCURRENTLY idx_lines_order ON public.lines (order_id);" },
});
const unindexedFk = partial<Finding>({
  id: "sql-lint:unindexed-fk:public.orders.customer_id",
  summary: "The foreign key on orders has no index on its columns.",
  subject: { kind: "table", name: "public.orders" },
  facts: { statement: { sql: doc.slice(0, doc.indexOf(";") + 1), start: 0, end: doc.indexOf(";") + 1, line: 1 } },
  fix: { sql: "CREATE INDEX CONCURRENTLY idx_orders_customer ON public.orders (customer_id);" },
});

function apply(text: string, changes: TextChange[]): string {
  return [...changes].sort((a, b) => b.from - a.from).reduce((t, c) => t.slice(0, c.from) + c.insert + t.slice(c.to), text);
}

test("a quick fix rewrites its whole statement, or adds the supporting index before it", () => {
  const rewrite = lintFix(doc, blockingIndex, "postgres")!;
  expect(rewrite.message).toBe("Applied safe SQL");
  expect(apply(doc, [rewrite.change]).endsWith("CREATE INDEX CONCURRENTLY idx_lines_order ON public.lines (order_id);")).toBe(true);

  const index = lintFix(doc, unindexedFk, "postgres")!;
  expect(index.message).toBe("Added supporting CREATE INDEX");
  expect(index.change).toEqual({ from: 0, to: 0, insert: `${unindexedFk.fix!.sql}\n` });

  expect(lintFix(doc, { ...blockingIndex, fix: null }, "postgres")).toBeNull();
  expect(lintFix(doc, { ...blockingIndex, fix: { ...blockingIndex.fix!, sql: "  " } }, "postgres")).toBeNull();
  expect(lintFix("-- changed\n" + doc, unindexedFk, "postgres")).toBeNull();
  expect(lintFix(doc, partial<Finding>({ ...unindexedFk, facts: {} }), "postgres")).toBeNull();
});

test("applying every fix edits each statement once, adds each index once, and keeps the rest", () => {
  const { changes, applied } = allLintFixes(doc, [unindexedFk, blockingIndex, unindexedFk, { ...blockingIndex, id: "other", fix: null }], "postgres");
  expect(applied).toBe(2);
  expect(apply(doc, changes)).toBe(`${unindexedFk.fix!.sql}
ALTER TABLE public.orders
  ADD CONSTRAINT fk_customer FOREIGN KEY (customer_id) REFERENCES customers(id);
${blockingIndex.fix!.sql}`);
  for (let i = 1; i < changes.length; i++) expect(changes[i]!.from).toBeGreaterThanOrEqual(changes[i - 1]!.to);

  expect(allLintFixes(doc, [{ ...blockingIndex, fix: null }], "postgres")).toEqual({ changes: [], applied: 0 });
  expect(allLintFixes("-- changed\n" + doc, [blockingIndex, unindexedFk], "postgres")).toEqual({ changes: [], applied: 0 });
});

test("an old finding cannot replace SQL extended after the lint check", () => {
  const original = "CREATE INDEX idx_customer ON public.orders (customer_id)";
  const finding = partial<Finding>({
    id: "sql-lint:index-without-concurrently:public.orders",
    facts: { statement: { sql: original, start: 0, end: original.length, line: 1 } },
    fix: { sql: "CREATE INDEX CONCURRENTLY idx_customer ON public.orders (customer_id);" },
  });
  for (const extension of [" WHERE archived = false;", " INCLUDE (status);", "\nWHERE archived = false"]) {
    const edited = original + extension;
    expect(lintFix(edited, finding, "postgres")).toBeNull();
    expect(allLintFixes(edited, [finding], "postgres")).toEqual({ changes: [], applied: 0 });
  }
  for (const suffix of ["", ";", " \n; "]) {
    const current = original + suffix;
    const fix = lintFix(current, finding, "postgres");
    expect(fix).not.toBeNull();
    expect(apply(current, [fix!.change]).trim()).toBe(finding.fix!.sql!);
  }
});

test("quick fixes retain prior SQL and inline comments on the same line", () => {
  for (const prefix of ["SET LOCAL lock_timeout = '1s'; ", "/* retain this comment */ "]) {
    const current = prefix + doc;
    const findings = [unindexedFk, blockingIndex].map((finding) => {
      const facts = finding.facts!;
      const statement = facts.statement!;
      return { ...finding, facts: { ...facts, statement: { ...statement, start: statement.start + prefix.length, end: statement.end + prefix.length } } };
    });
    const insertion = lintFix(current, findings[0]!, "postgres")!;
    expect(insertion.change.from).toBe(prefix.length);
    const result = allLintFixes(current, findings, "postgres");
    expect(result.applied).toBe(2);
    expect(apply(current, result.changes)).toBe(`${prefix}${unindexedFk.fix!.sql}\n${doc.slice(0, doc.indexOf(";") + 1)}\n${blockingIndex.fix!.sql}`);
  }
});

test("a lint replacement keeps the exact grammar-dependent statement range for every product", () => {
  const cases = [
    ["SQL Server", "mssql", String.raw`SELECT 'C:\' AS [a]];b]`, "\nGO 2 -- batch\n"],
    ["PostgreSQL", "postgres", String.raw`SELECT E'a\';b'`, ";\n"],
    ["TimescaleDB", "postgres", "SELECT $body$a;b$body$", ";\n"],
    ["YugabyteDB", "yugabyte", "SELECT $$a;b$$", ";\n"],
    ["MySQL", "mysql", String.raw`SELECT 'a\';b' AS \`a;b\``, ";\n"],
    ["MariaDB", "mysql", String.raw`SELECT 'a\';b'`, ";\n"],
    ["SQLite", "sqlite", String.raw`SELECT 'C:\'`, ";\n"],
    ["ClickHouse", "clickhouse", String.raw`SELECT 'a\';b'`, ";\n"],
  ] as const;
  for (const [product, engine, statement, separator] of cases) {
    const prefix = "-- keep this comment\n";
    const source = `${prefix}${statement}${separator}SELECT 2;`;
    const finding = partial<Finding>({
      id: "sql-lint:tracked-statement",
      facts: { statement: { sql: statement, start: prefix.length, end: prefix.length + statement.length, line: 2 } },
      fix: { sql: "SELECT 3;" },
    });
    const fix = lintFix(source, finding, engine);
    expect(fix?.change, product).toEqual({
      from: prefix.length,
      to: prefix.length + statement.length + (separator.startsWith(";") ? 1 : 0),
      insert: "SELECT 3;",
    });
  }
});

test("editing from a lint result currently throws for an unregistered id", () => {
  // Landing 1: keep the draft usable and withhold a fix when its statement range cannot be verified.
  expect(() => lintFix(doc, blockingIndex, "unregistered" as Engine)).toThrow(TypeError);
});
