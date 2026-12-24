//! Which clause of a schema change each rule reads, and how large a table has to be before it says so.
use std::sync::Mutex;

use culprit_check_kit::sql_lint::LintIndex;
use culprit_model::{Severity, catalog::ColumnInfo};

use super::*;

static NATIVE: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: &["AUTOSEQ"],
    volatile_default_functions: &["NEW_ID"],
    type_aliases: &[("int4", "integer")],
    type_spec_aliases: &[("text10", "varchar")],
    non_column_add_keywords: &["PARTITION"],
    alter_add_index_modifiers: &["FULLTEXT"],
    alter_add_index_keywords: &["KEY"],
    column_type_terminators: &["AFTER"],
    supports_bare_column_type_alter: true,
    supports_modify_change_column: true,
    forbids_online_index_in_transaction: true,
    ..SqlLintContribution::EMPTY
};

static RESERVES: GrammarProfile = GrammarProfile {
    reserved_identifiers: &["rank"],
    ..make_grammar(
        &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
        false,
        false,
        DollarQuote::Disabled,
        HashLineComment::Disabled,
    )
};

/// A column that gets longer keeps its rows here, and so does a type that is only spelled another way.
static WIDENING: Profile = Profile {
    grammar: &RESERVES,
    catalog: &CatalogProfile {
        metadata_only_type_widening: |old, old_params, new, new_params| {
            old == new
                && old_params.map(|(size, _)| size) <= new_params.map(|(size, _)| size)
                && old_params.and_then(|(_, scale)| scale) == new_params.and_then(|(_, scale)| scale)
        },
        ..CATALOG
    },
    ..PROFILE
};

/// Statements that touch everything, and what the linter asked about.
#[derive(Default)]
struct Busy(Mutex<Vec<String>>);

impl SqlLintWorkload for Busy {
    fn active_queries_touching(&self, schema: &str, table: &str, column: Option<&str>) -> Vec<QueryRef> {
        self.0.lock().unwrap().push(format!("{schema}.{table}{}", column.map(|c| format!(".{c}")).unwrap_or_default()));
        vec![QueryRef { id: "q1".into(), plan_node: None, note: None }]
    }
}

const MB: f64 = 1024.0 * 1024.0;

struct Database {
    orders: LintTable<'static>,
    /// Columns of an index on `orders`, and whether it is disabled.
    index: Option<(Vec<String>, bool)>,
    contribution: &'static SqlLintContribution,
}

fn database() -> Database {
    Database { orders: large_orders_table(), index: None, contribution: &NATIVE }
}

fn sized(rows: f64, bytes: f64) -> Database {
    let orders = LintTable { rows: Some(rows), total_bytes: Some(bytes), ..large_orders_table() };
    Database { orders, ..database() }
}

impl Database {
    fn told(&self, sql: &str, workload: &dyn SqlLintWorkload) -> SqlLintOutcome {
        self.read(|check, catalog| {
            try_lint_sql_with(check, catalog, sql, &WIDENING, self.contribution, workload).unwrap()
        })
    }

    /// How many indexes are written into the script.
    fn applied(&self, sql: &str) -> usize {
        self.read(|check, catalog| {
            try_apply_sql_fixes_with(check, catalog, sql, &WIDENING, self.contribution, &NoWorkload).unwrap().1
        })
    }

    fn read<R>(&self, read: impl FnOnce(&CheckId, &SqlLintCatalog<'_>) -> R) -> R {
        let check_id = CheckId::parse("sql-lint").unwrap();
        let server = sample_server();
        let customers = LintTable { name: "customers", rows: Some(10.0), total_bytes: Some(1.0), ..self.orders };
        let elsewhere = LintTable { schema: "archive", name: "lines", ..self.orders };
        let column = |schema: &str, table: &str, name: &str, data_type: &str| ColumnInfo {
            schema: schema.into(),
            table: table.into(),
            name: name.into(),
            data_type: data_type.into(),
            nullable: true,
            default: None,
            generated: false,
            ordinal: 1,
        };
        let columns = [
            column("archive", "orders", "customer_id", "date"),
            column("public", "lines", "customer_id", "date"),
            column("public", "orders", "note", "varchar(20)"),
            column("public", "orders", "price", "numeric(10,2)"),
            column("public", "orders", "customer_id", "INT"),
            column("archive", "customers", "id", "date"),
            column("public", "customers", "id", "int4"),
            column("public", "customers", "big_id", "bigint(20) unsigned"),
        ];
        let indexes = self.index.iter().map(|(columns, is_disabled)| LintIndex {
            schema: "public",
            table: "orders",
            name: "ix",
            columns,
            is_disabled: *is_disabled,
        });
        let catalog = SqlLintCatalog {
            server: &server,
            tables: vec![self.orders, customers, elsewhere],
            indexes: indexes.collect(),
            columns: &columns,
        };
        read(&check_id, &catalog)
    }

    fn rules(&self, sql: &str) -> Vec<String> {
        let outcome = self.told(sql, &NoWorkload);
        outcome.findings.iter().map(|finding| finding.id.as_str().replacen("sql-lint:", "", 1)).collect()
    }
}

fn rules(sql: &str) -> Vec<String> {
    database().rules(sql)
}

/// Statements that still use what goes away.
#[test]
fn a_statement_that_goes_away_is_looked_for_in_the_workload() {
    let asked = |contribution, sql: &str| {
        let workload = Busy::default();
        let outcome = Database { contribution, ..database() }.told(sql, &workload);
        let asked = workload.0.into_inner().unwrap();
        assert_eq!(asked.len(), outcome.findings.len(), "{sql}");
        for finding in &outcome.findings {
            assert_eq!((finding.severity, finding.queries.len()), (Severity::High, 1));
            assert_eq!(finding.id.as_str(), format!("sql-lint:workload-break:{}", asked[0]));
        }
        asked.into_iter().next().unwrap_or_default()
    };
    for (sql, subject) in [
        ("DROP TABLE orders", "public.orders"),
        ("DROP TABLE IF EXISTS public.orders", "public.orders"),
        ("DROP VIEW orders", ""),
        ("DROP TABLE missing", ""),
        ("ALTER TABLE orders DROP COLUMN note", "public.orders.note"),
        ("ALTER TABLE orders DROP note", "public.orders.note"),
        ("ALTER TABLE IF EXISTS ONLY orders DROP COLUMN IF EXISTS note", "public.orders.note"),
        ("ALTER TABLE orders DROP IF EXISTS note", "public.orders.note"),
        ("ALTER TABLE orders DROP CONSTRAINT note", ""),
        ("ALTER TABLE orders DROP FOREIGN KEY note", ""),
        ("ALTER TABLE orders DROP CHECK note", ""),
        ("ALTER TABLE orders DROP PRIMARY KEY", ""),
        ("ALTER TABLE orders DROP UNIQUE note", ""),
        ("ALTER TABLE orders DROP INDEX note", ""),
        ("ALTER TABLE orders RENAME COLUMN note TO remark", "public.orders.note"),
        ("ALTER TABLE orders RENAME note TO remark", "public.orders.note"),
        ("ALTER TABLE orders RENAME TO bills", "public.orders"),
        ("ALTER TABLE orders RENAME CONSTRAINT a TO b", ""),
        ("ALTER TABLE orders RENAME INDEX TO b", ""),
        ("ALTER TABLE orders RENAME KEY TO b", ""),
        ("ALTER TABLE orders RENAME note AS remark", ""),
        ("ALTER TABLE orders CHANGE note remark varchar(20)", "public.orders.note"),
        ("ALTER TABLE orders CHANGE COLUMN note remark varchar(20)", "public.orders.note"),
        ("ALTER TABLE orders CHANGE note NOTE varchar(20)", ""),
        ("ALTER VIEW orders DROP COLUMN note", ""),
        ("CREATE TABLE orders DROP COLUMN note", ""),
        ("ALTER TABLE orders", ""),
    ] {
        assert_eq!(asked(&NATIVE, sql), subject, "{sql}");
    }
    let change = "ALTER TABLE orders CHANGE note remark varchar(20)";
    assert_eq!(asked(&FIXTURE_CONTRIBUTION, change), "", "an engine without CHANGE");
}

/// `IF` and `EXISTS` belong to the statement only together. Alone, each is a name.
#[test]
fn half_of_if_exists_is_a_name() {
    let asked = |sql: &str| {
        let workload = Busy::default();
        database().told(sql, &workload);
        workload.0.into_inner().unwrap()
    };
    assert_eq!(asked("ALTER TABLE orders DROP COLUMN if"), ["public.orders.if"]);
    assert!(asked("ALTER TABLE missing EXISTS orders DROP COLUMN note").is_empty());
    assert!(asked("DROP TABLE missing EXISTS orders").is_empty());
    for (clause, rule) in [
        ("ADD COLUMN if NOT NULL", "not-null-without-default:public.orders.if"),
        ("ADD COLUMN code NOT EXISTS INT NOT NULL", "not-null-without-default:public.orders.code"),
        ("ADD COLUMN if NOT NULL DEFAULT new_id()", "volatile-default:public.orders.if"),
        ("ADD COLUMN token NOT EXISTS TEXT DEFAULT new_id()", "volatile-default:public.orders.token"),
    ] {
        assert_eq!(rules(&format!("ALTER TABLE orders {clause}")), [rule], "{clause}");
    }
    let key = "ALTER TABLE orders ADD FOREIGN KEY (exists) REFERENCES customers (id)";
    assert_eq!(rules(key), ["unindexed-fk:public.orders.exists"]);
    assert!(rules(&format!("ALTER TABLE orders ADD INDEX if (exists); {key}")).is_empty());
}

/// Tables of other schemas, and other tables of this one, have columns and indexes of the same name.
#[test]
fn a_column_and_an_index_are_those_of_the_table_itself() {
    assert!(rules("ALTER TABLE orders ALTER COLUMN customer_id TYPE int").is_empty());
    let indexed = Database { index: Some((vec!["customer_id".into()], false)), ..database() };
    let key = "ALTER TABLE customers ADD FOREIGN KEY (customer_id) REFERENCES orders (customer_id)";
    assert!(indexed.rules(key).contains(&"unindexed-fk:public.customers.customer_id".to_owned()));
}

/// Two reasons to write a table again are two findings.
#[test]
fn a_new_default_and_a_new_type_are_both_named() {
    let both = "ALTER TABLE orders ADD token TEXT DEFAULT new_id(), ALTER COLUMN note TYPE date";
    assert_eq!(rules(both), ["volatile-default:public.orders.token", "table-rewrite:public.orders"]);
}

#[test]
fn emptying_a_large_table_is_named() {
    for sql in ["TRUNCATE orders", "TRUNCATE TABLE orders", "TRUNCATE TABLE ONLY public.orders"] {
        assert_eq!(rules(sql), ["truncate:public.orders"], "{sql}");
    }
    for sql in ["TRUNCATE customers", "TRUNCATE missing", "TRUNCATE"] {
        assert!(rules(sql).is_empty(), "{sql}");
    }
    assert!(!sized(100_000.0, 0.0).rules("TRUNCATE orders").is_empty());
    assert!(!sized(0.0, 100.0 * MB).rules("TRUNCATE orders").is_empty());
    assert!(sized(99_999.0, 100.0 * MB - 1.0).rules("TRUNCATE orders").is_empty());
}

/// The rows already there have no value for a column that needs one.
#[test]
fn a_required_column_needs_a_value_for_the_rows_already_there() {
    let missing = "not-null-without-default:public.orders.code";
    for definition in [
        "ADD COLUMN code INT NOT NULL",
        "ADD code INT NOT NULL",
        "ADD COLUMN IF NOT EXISTS code INT NOT NULL",
        "ADD code INT CHECK (code > 0) NOT NULL",
        "ADD code INT CHECK (code IS NOT NULL) NOT NULL",
    ] {
        assert_eq!(rules(&format!("ALTER TABLE orders {definition}")), [missing], "{definition}");
    }
    for definition in [
        "ADD code INT",
        "ADD code INT NULL",
        "ADD code INT CHECK (code NOT NULL)",
        "ADD code INT CHECK (code IS NOT NULL)",
        "ADD code INT COMMENT IS NOT NULL",
        "ADD code INT NOT NULL DEFAULT 0",
        "ADD code INT NOT NULL GENERATED ALWAYS AS (1)",
        "ADD code INT IDENTITY NOT NULL",
        "ADD code autoseq NOT NULL",
        "ADD CONSTRAINT code NOT NULL",
        "ADD CHECK code NOT NULL",
        "ADD PRIMARY code NOT NULL",
        "ADD UNIQUE code NOT NULL",
        "ADD FOREIGN code NOT NULL",
        "ADD INDEX code NOT NULL",
        "ADD partition code NOT NULL",
        "SET code INT NOT NULL",
    ] {
        assert!(rules(&format!("ALTER TABLE orders {definition}")).is_empty(), "{definition}");
    }
    let add = "ALTER TABLE orders ADD code INT NOT NULL";
    assert_eq!(sized(1.0, 0.0).rules(add), [missing]);
    assert!(sized(0.0, 100.0 * MB).rules(add).is_empty(), "no row lacks a value");
}

/// Each row gets its own value, so the table is written again.
#[test]
fn a_default_that_differs_per_row_rewrites_a_large_table() {
    for definition in [
        "ADD COLUMN token TEXT DEFAULT new_id()",
        "ADD token TEXT DEFAULT new_id()",
        "ADD COLUMN IF NOT EXISTS token TEXT DEFAULT dbo.new_id()",
    ] {
        let found = rules(&format!("ALTER TABLE orders {definition}"));
        assert_eq!(found, ["volatile-default:public.orders.token"], "{definition}");
    }
    for definition in [
        "ADD token TEXT DEFAULT other()",
        "ADD token TEXT DEFAULT new_id",
        "ADD token TEXT new_id()",
        "SET token TEXT DEFAULT new_id()",
        "ADD CONSTRAINT token DEFAULT new_id()",
        "ADD CHECK token DEFAULT new_id()",
        "ADD PRIMARY token DEFAULT new_id()",
        "ADD UNIQUE token DEFAULT new_id()",
        "ADD FOREIGN token DEFAULT new_id()",
        "ADD EXCLUDE token DEFAULT new_id()",
    ] {
        assert!(rules(&format!("ALTER TABLE orders {definition}")).is_empty(), "{definition}");
    }
    let add = "ALTER TABLE orders ADD token TEXT DEFAULT new_id()";
    assert!(sized(99_999.0, 0.0).rules(add).is_empty());
}

#[test]
fn a_rewrite_is_urgent_from_a_million_rows_or_a_gigabyte() {
    let urgent = |rows, bytes, sql: &str| {
        let outcome = sized(rows, bytes).told(sql, &NoWorkload);
        assert_eq!(outcome.findings.len(), 1);
        outcome.findings[0].severity == Severity::High
    };
    for sql in ["ALTER TABLE orders ADD token TEXT DEFAULT new_id()", "ALTER TABLE orders ALTER COLUMN note TYPE date"]
    {
        assert!(urgent(1_000_000.0, 0.0, sql) && !urgent(999_999.0, 0.0, sql), "{sql}");
        assert!(urgent(100_000.0, 1024.0 * MB, sql) && !urgent(100_000.0, 1024.0 * MB - 1.0, sql), "{sql}");
    }
}

/// A new type means every row is written again, unless the old values already fit it as they are.
#[test]
fn a_new_column_type_rewrites_the_table_unless_the_values_stay() {
    let rewritten = ["table-rewrite:public.orders"];
    for clause in [
        "ALTER COLUMN note TYPE date",
        "ALTER note TYPE date",
        "ALTER COLUMN note SET DATA TYPE date",
        "ALTER COLUMN note TYPE varchar(19)",
        "ALTER COLUMN note TYPE varchar(20) USING trim(note)",
        "ALTER COLUMN note TYPE varchar(20) COLLATE german",
        "ALTER COLUMN price TYPE numeric(10, 3)",
        "ALTER COLUMN price TYPE decimal(9, 2)",
        "ALTER COLUMN unknown TYPE varchar(20)",
        "ALTER COLUMN note date",
        "MODIFY note date",
        "MODIFY COLUMN note date NOT NULL",
        "CHANGE note note date",
        "CHANGE COLUMN note note date",
    ] {
        assert_eq!(rules(&format!("ALTER TABLE orders {clause}")), rewritten, "{clause}");
    }
    for clause in [
        "ALTER COLUMN note TYPE varchar(20)",
        "ALTER COLUMN note TYPE character varying(30)",
        "ALTER COLUMN note TYPE text10(30)",
        "ALTER COLUMN NOTE TYPE VARCHAR(21)",
        "ALTER COLUMN price TYPE decimal(12, 2)",
        "ALTER COLUMN price numeric(12, 2)",
        "ALTER COLUMN note varchar(30) NOT NULL",
        "ALTER COLUMN note varchar(30) NULL",
        "MODIFY note varchar(30) DEFAULT 'x'",
        "MODIFY note varchar(30) GENERATED ALWAYS",
        "MODIFY note varchar(30) IDENTITY",
        "MODIFY note varchar(30) after price",
        "CHANGE note note varchar(30)",
        "ALTER COLUMN note SET DEFAULT 'x'",
        "ALTER COLUMN note DROP DEFAULT",
        "ALTER COLUMN note RESET (x)",
        "ALTER COLUMN note ADD GENERATED",
        "ALTER COLUMN note RESTART WITH 5",
        "ALTER COLUMN note SET STORAGE TYPE date",
        "ALTER COLUMN note TYPE",
        "ALTER COLUMN note NOT NULL",
        "ALTER COLUMN note",
        "ALTER note date",
        "DROP CONSTRAINT note TYPE date",
    ] {
        assert!(rules(&format!("ALTER TABLE orders {clause}")).is_empty(), "{clause}");
    }
    let twice = "ALTER TABLE orders ALTER COLUMN note TYPE date, ALTER COLUMN price TYPE date";
    assert_eq!(rules(twice), rewritten, "the table is written once");
    let again = "ALTER TABLE orders ALTER COLUMN note TYPE date; ALTER TABLE orders ALTER COLUMN price TYPE date";
    assert_eq!(rules(again).len(), 2);
    let small = "ALTER TABLE customers ALTER COLUMN id TYPE date";
    assert!(rules(small).is_empty());

    let standard = Database { contribution: &FIXTURE_CONTRIBUTION, ..database() };
    for clause in ["MODIFY note date", "CHANGE note note date", "ALTER COLUMN note date"] {
        assert!(standard.rules(&format!("ALTER TABLE orders {clause}")).is_empty(), "{clause}");
    }
}

const ADD_KEY: &str = "ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (customer_id) REFERENCES customers (id)";

#[test]
fn a_new_foreign_key_needs_an_index_that_leads_with_it() {
    let missing = ["unindexed-fk:public.orders.customer_id"];
    let with = |columns: &[&str], disabled| {
        let index = Some((columns.iter().map(|&column| column.into()).collect(), disabled));
        Database { index, ..database() }.rules(ADD_KEY)
    };
    assert_eq!(rules(ADD_KEY), missing);
    assert!(with(&["Customer_ID DESC", "note"], false).is_empty());
    assert_eq!(with(&["customer_id"], true), missing, "a disabled index serves nothing");
    assert_eq!(with(&["note", "customer_id"], false), missing);
    assert_eq!(with(&[], false), missing);

    let pair = "ALTER TABLE orders ADD FOREIGN KEY (a, b) REFERENCES customers (a, b)";
    let paired = |columns: &[&str]| {
        let index = Some((columns.iter().map(|&column| column.into()).collect(), false));
        Database { index, ..database() }.rules(pair).is_empty()
    };
    assert!(paired(&["b", "a"]) && paired(&["a", "b", "c"]));
    assert!(!paired(&["a"]) && !paired(&["a", "c", "b"]));

    let twice = format!("{ADD_KEY}, ADD FOREIGN KEY (customer_id) REFERENCES customers (id)");
    assert_eq!(rules(&twice), missing);
    let two = format!("{ADD_KEY}, ADD FOREIGN KEY (note) REFERENCES customers (id)");
    assert_eq!(rules(&two)[1], "unindexed-fk:public.orders.note");
    for sql in [
        "ALTER TABLE orders ADD FOREIGN KEY (customer_id)",
        "ALTER TABLE orders ADD FOREIGN KEY () REFERENCES customers (id)",
        "ALTER TABLE orders ADD FOREIGN KEY (customer_id) REFERENCES",
        "ALTER TABLE orders ADD PRIMARY KEY (customer_id)",
    ] {
        assert!(rules(sql).is_empty(), "{sql}");
    }
}

#[test]
fn a_foreign_key_without_an_index_is_urgent_on_a_large_table() {
    let severity = |rows| sized(rows, 0.0).told(ADD_KEY, &NoWorkload).findings[0].severity;
    assert_eq!(severity(100_000.0), Severity::High);
    assert_eq!(severity(99_999.0), Severity::Medium);
}

/// An index that the same script creates counts, whichever of them comes first.
#[test]
fn an_index_from_the_same_script_serves_the_key() {
    let served = |statement: &str| {
        let scripts = [format!("{statement};\n{ADD_KEY};"), format!("{ADD_KEY};\n{statement};")];
        let found = scripts.map(|script| rules(&script).contains(&"unindexed-fk:public.orders.customer_id".to_owned()));
        assert_eq!(found[0], found[1], "{statement}");
        !found[0]
    };
    for statement in [
        "CREATE INDEX ix ON orders (customer_id)",
        "CREATE UNIQUE INDEX ix ON ONLY public.orders (customer_id)",
        "CREATE INDEX ix ON orders USING btree (customer_id)",
        "ALTER TABLE orders ADD INDEX ix (customer_id)",
        "ALTER TABLE IF EXISTS ONLY orders ADD INDEX (customer_id)",
        "ALTER TABLE orders ADD UNIQUE INDEX ix (customer_id)",
        "ALTER TABLE orders ADD FULLTEXT KEY ix (customer_id)",
        "ALTER TABLE orders ADD KEY IF NOT EXISTS ix (customer_id)",
        "ALTER TABLE orders ADD INDEX ix USING btree (customer_id)",
        "ALTER TABLE orders ADD INDEX USING btree (customer_id)",
        "ALTER TABLE orders DROP CONSTRAINT x, ADD INDEX ix (customer_id)",
    ] {
        assert!(served(statement), "{statement}");
    }
    for statement in [
        "CREATE INDEX ix ON customers (customer_id)",
        "CREATE INDEX ix ON orders (note)",
        "CREATE INDEX ix orders (customer_id)",
        "CREATE STATISTICS s ON orders (customer_id)",
        "DROP INDEX ix ON orders (customer_id)",
        "ALTER INDEX orders ADD INDEX ix (customer_id)",
        "ALTER TABLE orders DROP INDEX ix (customer_id)",
        "ALTER TABLE orders ADD COLUMN ix (customer_id)",
        "ALTER TABLE customers EXISTS orders ADD INDEX ix (customer_id)",
    ] {
        assert!(!served(statement), "{statement}");
    }
}

/// The index is written into the script only where it can be created there, and only from names it can repeat.
#[test]
fn the_index_for_a_key_is_written_only_where_it_can_run() {
    let written = |sql: &str| {
        let outcome = database().told(sql, &NoWorkload);
        let finding = outcome.findings.iter().find(|finding| finding.id.as_str().contains("unindexed-fk")).unwrap();
        finding.fix.as_ref().unwrap().sql.is_some()
    };
    assert!(written(&ADD_KEY.replace("orders", "public.orders")));
    assert!(!written(&format!("BEGIN; {}", ADD_KEY.replace("orders", "public.orders"))));
    assert!(written(&format!("BEGIN; COMMIT; {}", ADD_KEY.replace("orders", "public.orders"))));
    assert!(written(ADD_KEY), "the catalog has one table of this name");
    let on = |column: &str| {
        written(&format!("ALTER TABLE public.orders ADD FOREIGN KEY ({column}) REFERENCES customers (id)"))
    };
    assert!(on("note") && !on("rank"), "a reserved word needs quotes that the statement doesn't have");

    let key = ADD_KEY.replace("orders", "public.orders");
    let anywhere = SqlLintContribution { forbids_online_index_in_transaction: false, ..NATIVE };
    let anywhere = Database { contribution: Box::leak(Box::new(anywhere)), ..database() };
    assert_eq!((database().applied(&key), anywhere.applied(&key)), (1, 1));
    let inside = format!("BEGIN; {key}");
    assert_eq!((database().applied(&inside), anywhere.applied(&inside)), (0, 1));
}

/// Rows are compared across two types, which can keep the index from being used.
#[test]
fn a_foreign_key_of_another_type_is_named() {
    let mismatched = |sql: &str| rules(sql).iter().any(|rule| rule.starts_with("fk-type-mismatch:public.orders."));
    assert!(!mismatched(ADD_KEY), "INT and int4 are one type");
    assert!(mismatched(&ADD_KEY.replace("(id)", "(big_id)")));
    assert!(mismatched(&ADD_KEY.replace("(customer_id)", "(note)")));
    assert!(!mismatched(&ADD_KEY.replace("(id)", "(missing)")));
    assert!(!mismatched(&ADD_KEY.replace("(id)", "")));
    assert!(!mismatched(&ADD_KEY.replace("customers", "missing")));
    assert!(mismatched("ALTER TABLE orders ADD FOREIGN KEY (missing, customer_id) REFERENCES customers (id, big_id)"));
}

#[test]
fn a_type_is_compared_by_its_name_and_its_sign() {
    for (spelled, name) in [
        (" INT ", "integer"),
        ("integer", "integer"),
        ("character varying(20)", "varchar"),
        ("bigint signed", "bigint"),
        ("bigint(20)unsigned", "bigint unsigned"),
        ("double  precision", "double precision"),
    ] {
        assert_eq!(normalized_base_type_with(spelled, &[]), name, "{spelled}");
    }
}

/// A transaction covers what follows its start, up to its end.
#[test]
fn a_transaction_begins_and_ends_with_its_own_words() {
    let inside = |start: &str| lint(&format!("{start};\nCREATE INDEX ix ON orders (id);")).findings.len() == 1;
    for start in [
        "BEGIN",
        "BEGIN WORK",
        "BEGIN TRANSACTION",
        "BEGIN ISOLATION LEVEL SERIALIZABLE",
        "BEGIN READ ONLY",
        "BEGIN NOT DEFERRABLE",
        "START TRANSACTION",
    ] {
        assert!(inside(start), "{start}");
    }
    for start in ["BEGIN DIALOG", "START SLAVE", "SELECT 1", "BEGIN; COMMIT", "BEGIN; ROLLBACK", "BEGIN; END"] {
        assert!(!inside(start), "{start}");
    }
}

/// A finding points at its statement in the script, counted the way an editor counts.
#[test]
fn a_finding_points_at_its_statement() {
    let script = "SELECT '🙂';\n\nALTER TABLE orders ADD code INT NOT NULL;";
    let outcome = database().told(script, &NoWorkload);
    let at = outcome.findings[0].facts.statement.as_ref().unwrap();
    assert_eq!((at.line, at.start, at.end), (3, 14, 14 + at.sql.encode_utf16().count()));
    assert!(at.sql.starts_with("ALTER TABLE"));
    assert_eq!(outcome.findings[0].facts.rule_id.as_deref(), Some("sql-lint:not-null-without-default"));
}
