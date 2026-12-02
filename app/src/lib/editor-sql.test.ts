import { expect, test } from "bun:test";
import type { Engine } from "../gen/Engine";
import { partial } from "../test/fixtures";
import {
  canOpenFixInEditor,
  canOpenQueryInEditor,
  countPlaceholders,
  locateFindingSpan,
  prepareQueryForEditor,
  prepareRawQueryTextForEditor,
  splitSqlStatements,
  statementEndOffset,
} from "./editor-sql";
import type { Finding } from "../gen/Finding";
import type { QueryStat } from "../gen/QueryStat";

test("a raw change row without admitted grammar keeps captured parameter text verbatim", () => {
  const text = "(@P1 int) SELECT @P1;";
  expect(prepareRawQueryTextForEditor(text, "unregistered" as Engine)).toBe(text);
  expect(prepareRawQueryTextForEditor(text, "mssql")).not.toBe(text);
});

// First statements mirror tests in crates/culprit-core/src/sql/tests.rs unless noted.
const boundaryCases: [name: string, engines: Engine[], statement: string, beforeTerminator?: string][] = [
  // never_marks_inside_strings_names_or_comments (line 567).
  ["doubled quote", ["mssql"], "UPDATE t SET note = N'it''s a delete'"],
  // a_setting_where_the_text_never_parses_does_not_refuse_a_read (line 323), extended from PostgreSQL to YugabyteDB, SQL Server and SQLite.
  ["literal backslash", ["mssql", "postgres", "yugabyte", "sqlite"], String.raw`SELECT 'C:\' AS p`],
  // a_setting_where_the_text_never_parses_does_not_refuse_a_read (line 321), extended from MySQL to ClickHouse.
  ["escaping backslash", ["mysql", "clickhouse"], String.raw`SELECT 'it\'s' AS s`],
  // postgres_quoting_is_followed (line 462), extended to YugabyteDB.
  ["escape string prefix", ["postgres", "yugabyte"], String.raw`SELECT E'a\'; b'`],
  // postgres_quoting_is_followed (line 462), with an adjacent operator, extended to YugabyteDB.
  ["escape string prefix after an operator", ["postgres", "yugabyte"], String.raw`SELECT 1 #E'a\'; b'`],
  // postgres_quoting_is_followed (line 462), with a lowercase prefix after an operator, extended to YugabyteDB.
  ["lowercase escape string prefix after an operator", ["postgres", "yugabyte"], String.raw`SELECT 1 #e'a\'; b'`],
  // Control for postgres_quoting_is_followed on both providers. lexer.rs:294–309 reads nameE as one word.
  ["identifier ending in E", ["postgres", "yugabyte"], String.raw`SELECT nameE'a\'`],
  // Control for postgres_quoting_is_followed on both providers. lexer.rs:340–346 allows # inside a word.
  ["identifier containing a hash and ending in E", ["postgres", "yugabyte"], String.raw`SELECT name#E'a\'`],
  // one_statement_with_trailing_noise_is_fine (line 232).
  ["semicolon in string", ["mssql"], "SELECT 'a;b' AS x"],
  // one_statement_with_trailing_noise_is_fine (line 233).
  ["semicolon in block comment", ["mssql"], "SELECT 1 /* a ; b */ + 1"],
  // mysql_backslashes_and_comments_follow_the_server (lines 443–446).
  ["semicolon in line comment", ["mysql"], "SELECT 1 -- note; still a comment", "\n"],
  // postgres_quoting_is_followed (line 459), extended to YugabyteDB and ClickHouse.
  ["semicolons in dollar quotes", ["postgres", "yugabyte", "clickhouse"], "SELECT $$a;b$$, $tag$ ; $tag$"],
];

for (const [name, engines, statement, beforeTerminator = ""] of boundaryCases) {
  for (const engine of engines) {
    test(`${engine}: ${name} respects the statement boundary`, () => {
      const first = `${statement}${beforeTerminator};`;
      const doc = `${first} SELECT 2;`;
      expect({
        statements: splitSqlStatements(doc, engine),
        firstEnd: statementEndOffset(doc, 0, statement.length, engine),
      }).toEqual({ statements: [statement, "SELECT 2"], firstEnd: first.length });
    });
  }
}

test("the template filter uses the same literal boundaries as the splitter", () => {
  const sqlite = String.raw`SELECT 'C:\' AS a, '<table>' AS b`;
  const mysql = String.raw`SELECT 'a\'; b' AS a, '<table>' AS b`;
  const evenBackslashes = String.raw`SELECT 'C:\\' AS a, '<table>' AS b`;
  expect(splitSqlStatements(`${sqlite}; SELECT 2;`, "sqlite")).toEqual([sqlite, "SELECT 2"]);
  expect(splitSqlStatements(`${mysql}; SELECT 2;`, "mysql")).toEqual([mysql, "SELECT 2"]);
  expect(splitSqlStatements(`${evenBackslashes}; SELECT 2;`, "mysql")).toEqual([evenBackslashes, "SELECT 2"]);
});

test("the template filter respects PostgreSQL escape prefixes and ordinary quotes in the same statement", () => {
  const prefixed = String.raw`SELECT 1 #e'a\'; <column>' AS a, 'C:\' AS b, '<table>' AS c`;
  const identifier = String.raw`SELECT name#E'a\' AS a, '<table>' AS b`;
  for (const engine of ["postgres", "yugabyte"] as const) {
    expect(splitSqlStatements(`${prefixed}; SELECT 2;`, engine)).toEqual([prefixed, "SELECT 2"]);
    expect(splitSqlStatements(`${identifier}; SELECT 2;`, engine)).toEqual([identifier, "SELECT 2"]);
  }
});

test("offset scanning starts at the given token even on a GO line", () => {
  const leadingGo = "GO\nSELECT 1;";
  const laterGo = "SELECT 0;\nGO\nSELECT 1;";
  expect(statementEndOffset(leadingGo, 0, 0, "mssql")).toBe(12);
  expect(statementEndOffset(laterGo, 10, 10, "mssql")).toBe(22);
  expect(splitSqlStatements(leadingGo, "mssql")).toEqual(["SELECT 1"]);
  expect(splitSqlStatements(laterGo, "mssql")).toEqual(["SELECT 0", "SELECT 1"]);
});

test("SQL editor: statement splitting, placeholders, finding spans and editor handoff", () => {
  function assert(cond: unknown, msg: string): void {
    if (!cond) throw new Error(msg);
  }

  // 1. Multi-statement splitting: lock-escalations Extended Events session + SELECT + commented WHILE template
  const escalationScript = `-- Example only: check lock footprint and required atomicity before batching
-- WHILE 1 = 1
-- BEGIN
--     UPDATE TOP (1000) dbo.orders SET /* the same changes */ WHERE /* the same filter, leaving out rows already changed */;
--     IF @@ROWCOUNT = 0 BREAK;
-- END;

-- SQL Server doesn't record which statement escalated: this session keeps the next ones with their statement.
IF NOT EXISTS (SELECT 1 FROM sys.database_event_sessions WHERE name = N'culprit_lock_escalation')
    CREATE EVENT SESSION culprit_lock_escalation ON DATABASE
    ADD EVENT sqlserver.lock_escalation (
        SET collect_statement = 1
        ACTION (sqlserver.sql_text, sqlserver.client_app_name))
    ADD TARGET package0.ring_buffer;
IF NOT EXISTS (SELECT 1 FROM sys.dm_xe_database_sessions WHERE name = N'culprit_lock_escalation')
    ALTER EVENT SESSION culprit_lock_escalation ON DATABASE STATE = START;

-- Then read what it caught
SELECT e.x.value('@timestamp', 'datetime2') AS at_utc
  FROM sys.dm_xe_database_session_targets t;

-- Once it has caught what you need, stop and remove it: DROP EVENT SESSION culprit_lock_escalation ON DATABASE;`;

  const stmts = splitSqlStatements(escalationScript, "mssql");
  assert(stmts.length === 3, `expected 3 statements, got ${stmts.length}`);
  assert(stmts[0]!.includes("CREATE EVENT SESSION culprit_lock_escalation"), "missing CREATE EVENT SESSION");
  assert(stmts[1]!.includes("ALTER EVENT SESSION culprit_lock_escalation"), "missing ALTER EVENT SESSION");
  assert(stmts[2]!.startsWith("-- Then read what it caught\nSELECT e.x.value"), "missing SELECT");

  // 2. Parameterized write and 85-parameter IN list should NOT offer "Open in editor"
  const bulkDelete = `delete from [dbo].[orders] where [dbo].[orders].[id] in (${Array.from({ length: 85 }, (_, i) => `@par${i}`).join(", ")})`;
  assert(countPlaceholders(bulkDelete) === 85, "expected 85 placeholders");
  assert(canOpenQueryInEditor(bulkDelete) === false, "85-param DELETE should not offer Open in editor");
  assert(canOpenQueryInEditor("UPDATE [dbo].[orders] SET [status] = @par0 WHERE [id] = @par1") === false, "parameterized UPDATE should not offer Open in editor");
  assert(canOpenQueryInEditor("(@P1 int, @P2 int) DELETE FROM [dbo].[orders] WHERE [id] = @P1 AND [customer_id] = @P2") === false, "plan-cache parameterized DELETE with leading (@P1...) should not offer Open in editor");
  assert(canOpenQueryInEditor("SELECT [id], [status] FROM [dbo].[orders] WHERE [customer_id] = @par0 AND [status] = @par1") === true, "2-param SELECT should offer Open in editor");

  // 3. Preparing a SQL Server SELECT with compiled parameters substitutes the compiled values
  const dummyQuery: QueryStat = {
    id: "36794",
    query_hash: null,
    text: "SELECT [id], [status] FROM [dbo].[orders] WHERE [customer_id] = @par0 AND [status] = @par1",
    parameters: "@par0 nvarchar(4000), @par1 int",
    object_name: null,
    executions: 10,
    total_time_ms: 100,
    mean_time_ms: 10,
    max_time_ms: 20,
    stddev_time_ms: null,
    cpu_time_ms: 50,
    rows: 10,
    logical_reads: 100,
    physical_reads: 0,
    temporary_work: null,
    first_seen: null,
    last_seen: null,
    plans: [{
      id: "1",
      executions: 10,
      total_time_ms: 100,
      mean_time_ms: 10,
      first_seen: null,
      last_seen: null,
      is_forced: false,
      min_time_ms: 5,
      max_time_ms: 20,
      stddev_time_ms: null,
      compiled: "@par0 = N'tenant-1', @par1 = (42)",
      cpu_time_ms: 50,
      logical_reads: 100,
    }],
    plan: null,
    waits: [],
    trend: null,
    spread: null,
    costs: null,
    rows_affected: null,
    plan_id: "1",
    requests: null,
    resolved_write_target: null,
  };

  const prepared = prepareQueryForEditor(dummyQuery, "mssql");
  assert(prepared.includes("WHERE [customer_id] = N'tenant-1' AND [status] = 42"), "expected compiled values to be substituted");

  // 4. Non-runnable fix.sql templates, hints, my.cnf snippets, and SQLite writes
  assert(canOpenFixInEditor("-- In the server configuration (my.cnf), then restart:\n[mysqld]\nperformance_schema = ON", "mysql") === false, "my.cnf-only snippet should not offer Open in editor");
  const myCnfPlusTruncate = `-- In the server configuration (my.cnf), then restart:
[mysqld]
performance_schema_digests_size = 50000
-- or start over now:
TRUNCATE TABLE performance_schema.events_statements_summary_by_digest;`;
  assert(canOpenFixInEditor(myCnfPlusTruncate, "mysql") === true, "my.cnf + TRUNCATE should offer Open in editor");
  assert(splitSqlStatements(myCnfPlusTruncate, "mysql").length === 1, "my.cnf block should be stripped leaving TRUNCATE");
  assert(splitSqlStatements(myCnfPlusTruncate, "mysql")[0]!.includes("TRUNCATE TABLE"), "expected TRUNCATE TABLE statement");

  assert(canOpenFixInEditor("OPTION (MAX_GRANT_PERCENT = 5);", "mssql") === false, "bare OPTION hint should not offer Open in editor");
  assert(canOpenFixInEditor("SELECT … FROM … WITH (UPDLOCK, ROWLOCK) WHERE …;", "mssql") === false, "ellipsis deadlock template should not offer Open in editor");
  assert(canOpenFixInEditor("ALTER ROLE <app_role> SET jit = off;", "postgres") === false, "unedited <app_role> template should not offer Open in editor");
  assert(canOpenFixInEditor("-- 1. append OPTION (RECOMPILE)", "mssql") === false, "comment-only fix should not offer Open in editor");

  const tempSpillFix = `-- For the role that runs this query (persists for new connections)
ALTER ROLE <app_role> SET work_mem = '64MB';

-- Or inside the transaction around this query only
SET LOCAL work_mem = '64MB';`;
  assert(canOpenFixInEditor(tempSpillFix, "postgres") === true, "mixed <app_role> + SET LOCAL should offer Open in editor");
  assert(splitSqlStatements(tempSpillFix, "postgres").length === 1 && splitSqlStatements(tempSpillFix, "postgres")[0]!.includes("SET LOCAL work_mem"), "unedited <app_role> statement should be skipped when running");

  assert(canOpenFixInEditor("CREATE INDEX ix_orders_status ON orders (status);", "sqlite") === false, "SQLite DDL should not offer Open in editor on read-only connection");
  expect(canOpenFixInEditor(String.raw`SELECT 'C:\' AS p; CREATE INDEX ix_orders_status ON orders (status);`, "sqlite")).toBe(false);
  assert(canOpenFixInEditor("CREATE INDEX ix_orders_status ON orders (status);", "postgres") === true, "Postgres DDL should offer Open in editor");

  // 5. T-SQL GO batch separator support
  const goBatch = `SELECT 1 AS a\nGO\nSELECT 2 AS b\nGO`;
  assert(splitSqlStatements(goBatch, "mssql").length === 2, "GO lines should split statements");

  // 6. Lint finding statement-span matching and semicolon end-offset scanning
  function makeFinding(doc: string, statement: string): Finding {
    const start = doc.indexOf(statement);
    return partial<Finding>({
      summary: "La migration doit être vérifiée.",
      subject: { kind: "table", name: "public.orders" },
      facts: { statement: { sql: statement, start, end: start + statement.length, line: doc.slice(0, start).split("\n").length } },
    });
  }

  const migrationScript = `-- Migration header with a; semicolon in comment
CREATE FUNCTION noop() RETURNS void AS $body$
BEGIN
  PERFORM 1;
END;
$body$ LANGUAGE plpgsql;

/* Block comment before the locking statement; */
CREATE INDEX idx_orders_customer
  ON public.orders (customer_id);
`;

  const indexFinding = makeFinding(migrationScript, "CREATE INDEX idx_orders_customer\n  ON public.orders (customer_id);");
  const span = locateFindingSpan(migrationScript, indexFinding, "postgres");
  assert(span !== null, "expected locateFindingSpan to find CREATE INDEX statement");
  assert(
    migrationScript.slice(span![0], span![1]) === "CREATE INDEX idx_orders_customer",
    `expected first line of CREATE INDEX, got ${JSON.stringify(migrationScript.slice(span![0], span![1]))}`,
  );

  const stmtEnd = statementEndOffset(migrationScript, span![0], span![1], "postgres");
  assert(
    migrationScript.slice(span![0], stmtEnd) === "CREATE INDEX idx_orders_customer\n  ON public.orders (customer_id);",
    `expected full CREATE INDEX statement up to semicolon, got ${JSON.stringify(migrationScript.slice(span![0], stmtEnd))}`,
  );

  // Without exact source evidence, a matching subject cannot authorize an editor change.
  expect(locateFindingSpan(migrationScript, {}, "postgres")).toBeNull();
  expect(locateFindingSpan("-- inserted before the original\n" + migrationScript, indexFinding, "postgres")).toBeNull();

  // T-SQL GO batch boundaries in locateFindingSpan and statementEndOffset
  const tsqlGoScript = `CREATE TABLE dbo.audit_log (id int)\nGO\nALTER TABLE dbo.orders\n  ADD status nvarchar(32)\n-- trailing comment before GO\nGO\nSELECT 1`;
  const tsqlSpan = locateFindingSpan(tsqlGoScript, makeFinding(tsqlGoScript, "ALTER TABLE dbo.orders\n  ADD status nvarchar(32)"), "mssql");
  assert(tsqlSpan !== null, "expected locateFindingSpan to find statement after GO");
  assert(
    tsqlGoScript.slice(tsqlSpan![0], tsqlSpan![1]) === "ALTER TABLE dbo.orders",
    `expected ALTER TABLE dbo.orders after GO, got ${JSON.stringify(tsqlGoScript.slice(tsqlSpan![0], tsqlSpan![1]))}`,
  );
  const tsqlEnd = statementEndOffset(tsqlGoScript, tsqlSpan![0], tsqlSpan![1], "mssql");
  assert(
    tsqlGoScript.slice(tsqlSpan![0], tsqlEnd) === "ALTER TABLE dbo.orders\n  ADD status nvarchar(32)",
    `expected statementEndOffset to stop at last token before GO, got ${JSON.stringify(tsqlGoScript.slice(tsqlSpan![0], tsqlEnd))}`,
  );

  // Multi-line statement without a trailing semicolon at EOF, plus T-SQL [[escaped]] brackets and Unicode İ
  const noSemicolonScript = `SELECT 'İ' AS [col]]1;still_bracket];\nCREATE INDEX idx_orders_customer\n  ON public.orders (customer_id)\n  -- trailing comment`;
  assert(splitSqlStatements(noSemicolonScript, "mssql").length === 2, "escaped T-SQL bracket ]] should not close bracket before ;");
  const noSemiSpan = locateFindingSpan(noSemicolonScript, makeFinding(noSemicolonScript, "CREATE INDEX idx_orders_customer\n  ON public.orders (customer_id)"), "mssql");
  assert(noSemiSpan !== null, "expected locateFindingSpan to locate statement after Unicode İ and [[bracket]]");
  assert(
    noSemicolonScript.slice(noSemiSpan![0], noSemiSpan![1]) === "CREATE INDEX idx_orders_customer",
    "expected first line of CREATE INDEX after Unicode İ",
  );
  const noSemiEnd = statementEndOffset(noSemicolonScript, noSemiSpan![0], noSemiSpan![1], "mssql");
  assert(
    noSemicolonScript.slice(noSemiSpan![0], noSemiEnd) === "CREATE INDEX idx_orders_customer\n  ON public.orders (customer_id)",
    `expected unterminated multi-line statement end to cover all tokens, got ${JSON.stringify(noSemicolonScript.slice(noSemiSpan![0], noSemiEnd))}`,
  );
});

test("the editor keeps quoted delimiters and placeholder spellings in every product", () => {
  const cases = [
    ["SQL Server", "mssql", "SELECT @P1 AS [a]];b]", "\nGO 2 -- batch\n", "@P1"],
    ["PostgreSQL", "postgres", 'SELECT $1 AS "a"";b"', ";\n", "$1"],
    ["TimescaleDB", "postgres", "SELECT $1, $tag$a;b$tag$", ";\n", "$1"],
    ["YugabyteDB", "yugabyte", 'SELECT $1, $$a;b$$', ";\n", "$1"],
    ["MySQL", "mysql", "SELECT ? AS `a``;b`", ";\n", "?"],
    ["MariaDB", "mysql", "SELECT ? AS `a;b`", ";\n", "?"],
    ["SQLite", "sqlite", 'SELECT ? AS "a"";b"', ";\n", "?"],
    ["ClickHouse", "clickhouse", "SELECT ? AS `a;b`", ";\n", "?"],
  ] as const;
  for (const [product, engine, statement, separator, bind] of cases) {
    expect(splitSqlStatements(`${statement}${separator}SELECT 2;`, engine), product).toEqual([statement, "SELECT 2"]);
    expect(countPlaceholders(`SELECT ${bind}, '?', '$2', '@P2' -- ?`), product).toBe(1);
  }
});

test("the splitter withholds statements when an engine has no known grammar", () => {
  const engine = "unregistered" as Engine;
  expect(splitSqlStatements("SELECT 1;", engine)).toEqual([]);
  expect(splitSqlStatements("SELECT 'a;b';\nGO\nSELECT 2;", engine)).toEqual([]);
  const query = partial<QueryStat>({ text: "(@P1 int) SELECT @P1;", parameters: "@P1 int" });
  expect(prepareQueryForEditor(query, engine)).toBe(query.text);
});
