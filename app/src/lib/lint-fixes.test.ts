import { expect, test } from "bun:test";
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
  id: "plugin.foreign-key-support:public.orders.customer_id",
  summary: "The foreign key on orders has no index on its columns.",
  subject: { kind: "table", name: "public.orders" },
  facts: { cause: "foreign-key-index", statement: { sql: doc.slice(0, doc.indexOf(";") + 1), start: 0, end: doc.indexOf(";") + 1, line: 1 } },
  fix: { sql: "CREATE INDEX CONCURRENTLY idx_orders_customer ON public.orders (customer_id);" },
});

function apply(text: string, changes: TextChange[]): string {
  return [...changes].sort((a, b) => b.from - a.from).reduce((t, c) => t.slice(0, c.from) + c.insert + t.slice(c.to), text);
}

test("a quick fix rewrites its whole statement, or adds the supporting index before it", () => {
  const rewrite = lintFix(doc, blockingIndex, doc)!;
  expect(rewrite.message).toBe("Applied safe SQL");
  expect(apply(doc, [rewrite.change]).endsWith("CREATE INDEX CONCURRENTLY idx_lines_order ON public.lines (order_id);")).toBe(true);

  const index = lintFix(doc, unindexedFk, doc)!;
  expect(index.message).toBe("Added supporting CREATE INDEX");
  expect(index.change).toEqual({ from: 0, to: 0, insert: `${unindexedFk.fix!.sql}\n` });
  const untyped = { ...unindexedFk, id: "sql-lint:unindexed-fk:public.orders.customer_id", facts: { ...unindexedFk.facts! } };
  delete untyped.facts.cause;
  expect(lintFix(doc, untyped, doc)!.change).toEqual({ from: 0, to: doc.indexOf(";") + 1, insert: unindexedFk.fix!.sql! });

  expect(lintFix(doc, { ...blockingIndex, fix: null }, doc)).toBeNull();
  expect(lintFix(doc, { ...blockingIndex, fix: { ...blockingIndex.fix!, sql: "  " } }, doc)).toBeNull();
  expect(lintFix("-- changed\n" + doc, unindexedFk, doc)).toBeNull();
  expect(lintFix(doc, partial<Finding>({ ...unindexedFk, facts: {} }), doc)).toBeNull();
});

test("applying every fix edits each statement once, adds each index once, and keeps the rest", () => {
  const { changes, applied } = allLintFixes(doc, [unindexedFk, blockingIndex, unindexedFk, { ...blockingIndex, fix: null }], doc);
  expect(applied).toBe(2);
  expect(apply(doc, changes)).toBe(`${unindexedFk.fix!.sql}
ALTER TABLE public.orders
  ADD CONSTRAINT fk_customer FOREIGN KEY (customer_id) REFERENCES customers(id);
${blockingIndex.fix!.sql}`);
  for (let i = 1; i < changes.length; i++) expect(changes[i]!.from).toBeGreaterThanOrEqual(changes[i - 1]!.to);

  expect(allLintFixes(doc, [{ ...blockingIndex, fix: null }], doc)).toEqual({ changes: [], applied: 0 });
  expect(allLintFixes("-- changed\n" + doc, [blockingIndex, unindexedFk], doc)).toEqual({ changes: [], applied: 0 });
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
    expect(lintFix(edited, finding, original)).toBeNull();
    expect(allLintFixes(edited, [finding], original)).toEqual({ changes: [], applied: 0 });
  }
  for (const suffix of ["", ";", " \n; "]) {
    const current = original + suffix;
    const end = current.trimEnd().length;
    const fresh = partial<Finding>({ ...finding, facts: { statement: { sql: current.slice(0, end), start: 0, end, line: 1 } } });
    const fix = lintFix(current, fresh, current);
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
    const insertion = lintFix(current, findings[0]!, current)!;
    expect(insertion.change.from).toBe(prefix.length);
    const result = allLintFixes(current, findings, current);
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
  for (const [product, _engine, statement, separator] of cases) {
    const prefix = "-- keep this comment\n";
    const source = `${prefix}${statement}${separator}SELECT 2;`;
    const span = statement + (separator.startsWith(";") ? ";" : "");
    const finding = partial<Finding>({
      id: "sql-lint:tracked-statement",
      facts: { statement: { sql: span, start: prefix.length, end: prefix.length + span.length, line: 2 } },
      fix: { sql: "SELECT 3;" },
    });
    const fix = lintFix(source, finding, source);
    expect(fix?.change, product).toEqual({
      from: prefix.length,
      to: prefix.length + statement.length + (separator.startsWith(";") ? 1 : 0),
      insert: "SELECT 3;",
    });
  }
});

test("a matching document still needs a valid native statement range", () => {
  const bad = { ...blockingIndex, facts: { ...blockingIndex.facts!, statement: { ...blockingIndex.facts!.statement!, end: doc.length + 1 } } };
  expect(lintFix(doc, bad, doc)).toBeNull();
  expect(allLintFixes(doc, [bad], doc)).toEqual({ changes: [], applied: 0 });
});
