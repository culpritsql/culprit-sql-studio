//! Deadlocks, explained: the processes and locks in the cycle, which pattern it is, and the fixes that make it go away.
//! Engines parse their own formats (SQL Server deadlock XML, InnoDB status, Postgres log lines) into this model;
//! `classify` names the pattern and writes the plain-language story.

pub use culprit_model::plan::deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockPattern, DeadlockPolicy, DeadlockProcess, DeadlockReport,
    DeadlockResource, LockHolder, classify_for, redact_processes_for_grammar,
};

pub fn redact_in(deadlock: &mut Deadlock, profile: &crate::Profile) {
    redact_processes_for_grammar(&mut deadlock.processes, profile.grammar());
    classify_in(profile, deadlock);
}

/// Classify a deadlock decoded from the native Showplan format.
pub fn classify_mssql(deadlock: &mut Deadlock) {
    classify_in(crate::engines::native_policy::mssql(), deadlock);
}

/// Classify a deadlock decoded from the native InnoDB format.
pub fn classify_mysql(deadlock: &mut Deadlock) {
    classify_in(crate::engines::native_policy::mysql(), deadlock);
}

/// Classify a deadlock decoded from the native PostgreSQL log format.
pub fn classify_postgres(deadlock: &mut Deadlock) {
    classify_in(crate::engines::native_policy::postgres(), deadlock);
}

pub fn classify_in(profile: &crate::Profile, deadlock: &mut Deadlock) {
    classify_for(
        DeadlockPolicy {
            key_lookup_uses_rcsi: profile.deadlock_key_lookup_uses_rcsi(),
            write_lock_hint_sql: profile.deadlock_write_lock_hint_sql(),
            retry_detail: profile.deadlock_retry_detail(),
        },
        deadlock,
    );
}

#[cfg(test)]
mod tests {
    use super::{
        Deadlock, DeadlockFix, DeadlockFixKind, DeadlockPattern, DeadlockPolicy, DeadlockProcess, DeadlockReport,
        DeadlockResource, LockHolder, classify_for, classify_in, redact_processes_for_grammar,
    };
    use crate::MeasurementScope;

    #[test]
    fn deadlock_report_scope_is_required_nullable_and_preserves_unresolved_history() {
        let graph = Deadlock::new("copied database source label", None, vec![], vec![]);
        let report = DeadlockReport { deadlocks: vec![graph], ..Default::default() };
        let mut encoded = serde_json::to_value(&report).unwrap();
        assert!(encoded["scope"].is_null());
        let decoded: DeadlockReport = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded, report);
        assert!(!decoded.has_database_scope());
        encoded.as_object_mut().unwrap().remove("scope");
        assert!(serde_json::from_value::<DeadlockReport>(encoded).is_err());
    }

    #[test]
    fn only_native_database_scope_qualifies_database_deadlock_counts() {
        for scope in [
            None,
            Some(MeasurementScope::Pool),
            Some(MeasurementScope::Node),
            Some(MeasurementScope::Cluster),
            Some(MeasurementScope::Server),
            Some(MeasurementScope::Session),
            Some(MeasurementScope::File),
            Some(MeasurementScope::Unknown),
            Some(MeasurementScope::Database),
        ] {
            let report = DeadlockReport { scope, source: "pg_stat_database".into(), ..Default::default() };
            let decoded: DeadlockReport = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
            assert_eq!(decoded.has_database_scope(), scope == Some(MeasurementScope::Database));
            assert_eq!(decoded.scope, scope);
        }
    }

    fn process(id: &str, session: &str, victim: bool) -> DeadlockProcess {
        DeadlockProcess {
            id: id.into(),
            session: Some(session.into()),
            victim,
            database: Some("shop".into()),
            ..Default::default()
        }
    }

    fn resource(kind: &str, object: &str, index: &str, holder: (&str, &str), waiter: (&str, &str)) -> DeadlockResource {
        DeadlockResource {
            id: format!("{kind}-{object}-{index}"),
            kind: kind.into(),
            object: Some(object.into()),
            index: Some(index.into()),
            holders: vec![LockHolder { process: holder.0.into(), mode: Some(holder.1.into()) }],
            waiters: vec![LockHolder { process: waiter.0.into(), mode: Some(waiter.1.into()) }],
        }
    }

    #[test]
    fn a_key_lookup_deadlock_is_named_and_offers_a_covering_index_and_rcsi() {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        let mut d = Deadlock::new(
            "pasted",
            Some("2026-10-11T12:00:00Z".into()),
            vec![process("p1", "61", true), process("p2", "64", false)],
            vec![
                resource("keylock", "shop.customers", "ix_customers_email", ("p1", "S"), ("p2", "X")),
                resource("keylock", "shop.customers", "PK_customers", ("p2", "X"), ("p1", "S")),
            ],
        );
        crate::deadlock::classify_in(crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).spec(), &mut d);
        assert_eq!(d.pattern, DeadlockPattern::KeyLookup);
        assert!(d.headline.starts_with("Key-lookup deadlock on shop.customers: a read through ix_customers_email"));
        assert!(d.headline.contains("session 61's transaction was rolled back"));
        assert!(d.fixes.iter().any(|f| f.finding.as_deref() == Some("config:read-committed-snapshot")));
        assert!(d.fixes.iter().any(|f| f.sql.as_deref().is_some_and(|s| s.contains("[shop]"))));
    }

    #[test]
    fn opposite_order_conversion_and_parallelism() {
        let roster = culprit_portable_roster::builtin_roster();
        let mssql_profile = crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).spec();
        let mut d = Deadlock::new(
            "pasted",
            None,
            vec![process("p1", "61", true), process("p2", "64", false)],
            vec![
                resource("keylock", "shop.orders", "PK_orders", ("p1", "X"), ("p2", "X")),
                resource("keylock", "shop.customers", "PK_customers", ("p2", "X"), ("p1", "X")),
            ],
        );
        crate::deadlock::classify_in(mssql_profile, &mut d);
        assert_eq!(d.pattern, DeadlockPattern::OppositeOrder);
        assert!(d.headline.contains("shop.customers and shop.orders in opposite order"));

        let shared = DeadlockResource {
            id: "r".into(),
            kind: "keylock".into(),
            object: Some("shop.orders".into()),
            index: Some("PK_orders".into()),
            holders: vec![
                LockHolder { process: "p1".into(), mode: Some("S".into()) },
                LockHolder { process: "p2".into(), mode: Some("S".into()) },
            ],
            waiters: vec![
                LockHolder { process: "p1".into(), mode: Some("X".into()) },
                LockHolder { process: "p2".into(), mode: Some("X".into()) },
            ],
        };
        let mut c =
            Deadlock::new("pasted", None, vec![process("p1", "61", false), process("p2", "64", true)], vec![shared]);
        crate::deadlock::classify_in(crate::test_support::engine(&roster, &crate::engine_ids::MYSQL).spec(), &mut c);
        assert_eq!(c.pattern, DeadlockPattern::LockConversion);
        assert!(c.fixes[0].sql.as_deref().unwrap().contains("FOR UPDATE"));

        let mut p = Deadlock::new(
            "pasted",
            None,
            vec![process("p1", "70", false), process("p2", "70", false)],
            vec![DeadlockResource { id: "e".into(), kind: "exchangeEvent".into(), ..Default::default() }],
        );
        crate::deadlock::classify_in(mssql_profile, &mut p);
        assert_eq!(p.pattern, DeadlockPattern::Parallelism);
    }

    /// Every pattern, with and without a victim, a session or tables, as each engine words it.
    fn every_case() -> Vec<(&'static str, Deadlock)> {
        let held =
            |kind: &str, object: Option<&str>, index: Option<&str>, holder: &str, waiter: &str| DeadlockResource {
                id: format!("{kind}{object:?}{index:?}{holder}"),
                kind: kind.into(),
                object: object.map(str::to_string),
                index: index.map(str::to_string),
                holders: vec![LockHolder { process: holder.into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: waiter.into(), mode: Some("X".into()) }],
            };
        let two = |victim: bool| vec![process("p1", "61", victim), process("p2", "64", false)];
        let mut cases = vec![
            (
                "key lookup",
                Deadlock::new(
                    "pasted",
                    None,
                    two(true),
                    vec![
                        held("keylock", Some("shop.customers"), Some("ix_email"), "p1", "p2"),
                        held("keylock", Some("shop.customers"), Some("PK_customers"), "p2", "p1"),
                    ],
                ),
            ),
            (
                "key lookup, no secondary named, no victim",
                Deadlock::new(
                    "pasted",
                    None,
                    two(false),
                    vec![
                        held("keylock", Some("shop.customers"), Some("PK_customers"), "p1", "p2"),
                        held("keylock", Some("shop.customers"), Some("ix_clustered"), "p2", "p1"),
                    ],
                ),
            ),
            (
                "conversion",
                Deadlock::new(
                    "pasted",
                    None,
                    two(true),
                    vec![DeadlockResource {
                        id: "r".into(),
                        kind: "keylock".into(),
                        object: Some("shop.orders".into()),
                        index: Some("PK_orders".into()),
                        holders: vec![
                            LockHolder { process: "p1".into(), mode: Some("S".into()) },
                            LockHolder { process: "p2".into(), mode: Some("S".into()) },
                        ],
                        waiters: vec![
                            LockHolder { process: "p1".into(), mode: Some("X".into()) },
                            LockHolder { process: "p2".into(), mode: Some("X".into()) },
                        ],
                    }],
                ),
            ),
            (
                "opposite order, who held what",
                Deadlock::new(
                    "pasted",
                    None,
                    two(true),
                    vec![
                        held("keylock", Some("shop.orders"), Some("PK_orders"), "p1", "p2"),
                        held("keylock", Some("shop.customers"), Some("PK_customers"), "p2", "p1"),
                    ],
                ),
            ),
            (
                "opposite order, rows of one table",
                Deadlock::new(
                    "pasted",
                    None,
                    vec![
                        DeadlockProcess { session: None, ..process("p1", "", true) },
                        DeadlockProcess { session: None, ..process("p2", "", false) },
                    ],
                    vec![
                        held("metadata", Some("shop.orders"), Some("ix_a"), "p1", "p2"),
                        held("metadata", Some("shop.orders"), Some("ix_b"), "p2", "p1"),
                    ],
                ),
            ),
            (
                "opposite order, who ran what",
                Deadlock::new(
                    "pasted",
                    None,
                    vec![
                        DeadlockProcess {
                            statement: Some("UPDATE customers SET name = $1 WHERE id = $2".into()),
                            ..process("p1", "539", true)
                        },
                        DeadlockProcess {
                            statement: Some(format!("UPDATE orders SET note = '{}' WHERE id = $1", "x".repeat(80))),
                            ..process("p2", "545", false)
                        },
                    ],
                    vec![held("transaction", None, None, "p1", "p2"), held("transaction", None, None, "p2", "p1")],
                ),
            ),
            (
                "opposite order, nothing named",
                Deadlock::new(
                    "pasted",
                    None,
                    two(false),
                    vec![held("transaction", None, None, "p1", "p2"), held("transaction", None, None, "p2", "p1")],
                ),
            ),
            (
                "escalation",
                Deadlock::new(
                    "pasted",
                    None,
                    two(true),
                    vec![held("objectlock", Some("shop.orders"), None, "p1", "p2")],
                ),
            ),
            (
                "parallelism",
                Deadlock::new(
                    "pasted",
                    None,
                    vec![process("p1", "70", false), process("p2", "70", false)],
                    vec![DeadlockResource { id: "e".into(), kind: "exchangeEvent".into(), ..Default::default() }],
                ),
            ),
            (
                "cycle of three on three tables",
                Deadlock::new(
                    "pasted",
                    None,
                    vec![process("p1", "61", true), process("p2", "64", false), process("p3", "66", false)],
                    vec![held("keylock", Some("shop.a"), Some("PK_a"), "p1", "p2")],
                ),
            ),
        ];
        let mut three = cases.last().unwrap().1.clone();
        three.resources[0].object = None;
        three.processes[0].victim = false;
        cases.push(("cycle, nothing named", three));
        let tables = Deadlock::new(
            "pasted",
            None,
            vec![
                process("p1", "61", true),
                DeadlockProcess { session: None, ..process("p2", "", false) },
                process("p3", "66", false),
            ],
            vec![
                held("keylock", Some("shop.a"), Some("PK_a"), "p1", "p2"),
                held("keylock", Some("shop.b"), Some("PK_b"), "p2", "p3"),
                held("keylock", Some("shop.c"), Some("PK_c"), "p3", "p1"),
            ],
        );
        cases.push(("three tables, a process with no session", tables));
        cases
    }

    // What a deadlock says, word for word, for every pattern on every engine: its messages come from locales/en.json.
    #[test]
    fn every_pattern_says_what_happened_in_english() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut out = Vec::new();
        for pattern in [
            DeadlockPattern::KeyLookup,
            DeadlockPattern::LockConversion,
            DeadlockPattern::OppositeOrder,
            DeadlockPattern::LockEscalation,
            DeadlockPattern::Parallelism,
            DeadlockPattern::Cycle,
        ] {
            out.push(format!("{pattern:?}: {}", pattern.label()));
        }
        // These fixtures use backend session IDs and relational row-lock graphs.
        for engine in [
            crate::engine_ids::MSSQL,
            crate::engine_ids::POSTGRES,
            crate::engine_ids::YUGABYTE,
            crate::engine_ids::MYSQL,
            crate::engine_ids::SQLITE,
        ] {
            // Every pattern on SQL Server; elsewhere the cases whose fixes are the engine's own.
            for (name, case) in every_case()
                .into_iter()
                .filter(|(name, _)| engine == crate::engine_ids::MSSQL || matches!(*name, "key lookup" | "conversion"))
            {
                let mut d = case.clone();
                crate::deadlock::classify_in(crate::test_support::engine(&roster, &engine).spec(), &mut d);
                out.push(format!("\n## {engine:?} {name}: {:?}\n{}\n{}", d.pattern, d.headline, d.explanation));
                for fix in &d.fixes {
                    out.push(format!(
                        "- {} | {} | {} | {}",
                        fix.title,
                        fix.detail,
                        fix.sql.as_deref().unwrap_or("-"),
                        fix.finding.as_deref().unwrap_or("-")
                    ));
                }
            }
        }
        let got = out.join("\n");
        assert_eq!(
            got,
            r#"KeyLookup: key-lookup deadlock
LockConversion: read-then-update
OppositeOrder: opposite access order
LockEscalation: lock escalation
Parallelism: intra-query parallelism
Cycle: lock cycle

## EngineId("mssql") key lookup: KeyLookup
Key-lookup deadlock on shop.customers: a read through ix_email and a write to the same rows took their locks in opposite order; session 61's transaction was rolled back.
The read finds rows through ix_email and then looks each one up in the table's main index; the write changes the main index first and then ix_email. Each ends up holding the lock the other needs next. It recurs whenever the two statements touch the same rows at the same time.
- Make the read skip the lookup | Add the columns the read needs to ix_email (as INCLUDE columns) so it never touches the main index the write locks. The query's plan in Queries shows the Key Lookup and its output columns. | - | -
- Let reads stop taking shared locks | With READ_COMMITTED_SNAPSHOT on, reads use row versions instead of shared locks, so a read can't be part of this cycle. It costs some tempdb space for the versions. | ALTER DATABASE [shop] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE; | config:read-committed-snapshot
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") key lookup, no secondary named, no victim: KeyLookup
Key-lookup deadlock on shop.customers: a read through a secondary index and a write to the same rows took their locks in opposite order.
The read finds rows through a secondary index and then looks each one up in the table's main index; the write changes the main index first and then the secondary index. Each ends up holding the lock the other needs next. It recurs whenever the two statements touch the same rows at the same time.
- Make the read skip the lookup | Add the columns the read needs to the index it seeks (as INCLUDE columns) so it never touches the main index the write locks. The query's plan in Queries shows the Key Lookup and its output columns. | - | -
- Let reads stop taking shared locks | With READ_COMMITTED_SNAPSHOT on, reads use row versions instead of shared locks, so a read can't be part of this cycle. It costs some tempdb space for the versions. | ALTER DATABASE [shop] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE; | config:read-committed-snapshot
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") conversion: LockConversion
Two transactions read the same rows of shop.orders, then both tried to change them; session 61's transaction was rolled back.
Both took a shared lock to read, then asked for an exclusive lock to write. A shared lock lets the other reader in, so neither can upgrade: whoever asks second deadlocks. Typical of 'read, check, then update' code.
- Take the write lock when you read | Read the rows you are about to change with an update lock, or do the check and the change in one UPDATE … WHERE statement. | SELECT … FROM … WITH (UPDLOCK, ROWLOCK) WHERE …; | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") opposite order, who held what: OppositeOrder
Two transactions locked shop.customers and shop.orders in opposite order and waited on each other; session 61's transaction was rolled back.
Session 61 held shop.orders and wanted shop.customers; session 64 held shop.customers and wanted shop.orders. With the same order in both, the second would simply wait instead of deadlocking.
- Touch tables and rows in the same order everywhere | Make every code path that changes shop.customers and shop.orders do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") opposite order, rows of one table: OppositeOrder
Two transactions locked shop.orders in opposite order and waited on each other; process p1's transaction was rolled back.
Process p1 held a row of shop.orders (ix_a) and wanted a row of shop.orders (ix_b); process p2 held a row of shop.orders (ix_b) and wanted a row of shop.orders (ix_a). With the same order in both, the second would simply wait instead of deadlocking.
- Touch tables and rows in the same order everywhere | Make every code path that changes shop.orders do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") opposite order, who ran what: OppositeOrder
Two transactions locked the same data in opposite order and waited on each other; session 539's transaction was rolled back.
Each transaction had already changed rows the other one wanted next: session 539 was running “UPDATE customers SET name = $1 WHERE id = $2” and session 545 “UPDATE orders SET note = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx…”. With the same order in both, the second would simply wait instead of deadlocking.
- Touch tables and rows in the same order everywhere | Make every code path that changes the same data do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") opposite order, nothing named: OppositeOrder
Two transactions locked the same data in opposite order and waited on each other.
Each transaction locked one thing and then wanted what the other had already locked. With the same order in both, the second would simply wait instead of deadlocking.
- Touch tables and rows in the same order everywhere | Make every code path that changes the same data do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") escalation: LockEscalation
A table-wide lock on shop.orders (lock escalation) collided with another transaction; session 61's transaction was rolled back.
SQL Server turned thousands of row locks into one lock on the whole table to save memory. That table lock blocks everyone touching the table, so an otherwise harmless overlap became a cycle.
- Change fewer rows per statement | Modify in batches (for example 2,000 rows at a time) and index the WHERE columns, so SQL Server keeps row locks instead of locking the whole table. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") parallelism: Parallelism
A parallel query deadlocked with its own threads; SQL Server broke the cycle, but the query lost time.
Threads of the same parallel plan exchange rows and waited on each other. These are usually a symptom of a plan that goes parallel when it shouldn't (a scan that an index would avoid).
- Fix the plan that goes parallel | Find the query in Queries: usually a scan an index would avoid. As a stopgap, OPTION (MAXDOP 1) on that query, or raise cost threshold for parallelism if it is still 5. | - | config:cost-threshold-for-parallelism

## EngineId("mssql") cycle of three on three tables: Cycle
3 transactions waited on each other in a cycle on shop.a; session 61's transaction was rolled back.
Each transaction holds a lock the next one needs. Consistent access order and shorter transactions break most cycles.
- Touch tables and rows in the same order everywhere | Make every code path that changes shop.a do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") cycle, nothing named: Cycle
3 transactions waited on each other in a cycle on the same data.
Each transaction holds a lock the next one needs. Consistent access order and shorter transactions break most cycles.
- Touch tables and rows in the same order everywhere | Make every code path that changes the same data do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") three tables, a process with no session: OppositeOrder
Two transactions locked shop.a, shop.b and shop.c in opposite order and waited on each other; session 61's transaction was rolled back.
Session 61 held shop.a and wanted shop.c; process p2 held shop.b and wanted shop.a; session 66 held shop.c and wanted shop.b. With the same order in both, the second would simply wait instead of deadlocking.
- Touch tables and rows in the same order everywhere | Make every code path that changes shop.a, shop.b and shop.c do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("postgres") key lookup: KeyLookup
Key-lookup deadlock on shop.customers: a read through ix_email and a write to the same rows took their locks in opposite order; session 61's transaction was rolled back.
The read finds rows through ix_email and then looks each one up in the table's main index; the write changes the main index first and then ix_email. Each ends up holding the lock the other needs next. It recurs whenever the two statements touch the same rows at the same time.
- Change rows through the primary key | Look up the primary key values first, then update or lock by primary key, so both statements lock the main index in the same order. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLSTATE 40P01 and run the transaction again. | - | -

## EngineId("postgres") conversion: LockConversion
Two transactions read the same rows of shop.orders, then both tried to change them; session 61's transaction was rolled back.
Both took a shared lock to read, then asked for an exclusive lock to write. A shared lock lets the other reader in, so neither can upgrade: whoever asks second deadlocks. Typical of 'read, check, then update' code.
- Take the write lock when you read | Read the rows you are about to change with an update lock, or do the check and the change in one UPDATE … WHERE statement. | SELECT … FROM … WHERE … FOR UPDATE; | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLSTATE 40P01 and run the transaction again. | - | -

## EngineId("yugabyte") key lookup: KeyLookup
Key-lookup deadlock on shop.customers: a read through ix_email and a write to the same rows took their locks in opposite order; session 61's transaction was rolled back.
The read finds rows through ix_email and then looks each one up in the table's main index; the write changes the main index first and then ix_email. Each ends up holding the lock the other needs next. It recurs whenever the two statements touch the same rows at the same time.
- Change rows through the primary key | Look up the primary key values first, then update or lock by primary key, so both statements lock the main index in the same order. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLSTATE 40P01 and run the transaction again. | - | -

## EngineId("yugabyte") conversion: LockConversion
Two transactions read the same rows of shop.orders, then both tried to change them; session 61's transaction was rolled back.
Both took a shared lock to read, then asked for an exclusive lock to write. A shared lock lets the other reader in, so neither can upgrade: whoever asks second deadlocks. Typical of 'read, check, then update' code.
- Take the write lock when you read | Read the rows you are about to change with an update lock, or do the check and the change in one UPDATE … WHERE statement. | SELECT … FROM … WHERE … FOR UPDATE; | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLSTATE 40P01 and run the transaction again. | - | -

## EngineId("mysql") key lookup: KeyLookup
Key-lookup deadlock on shop.customers: a read through ix_email and a write to the same rows took their locks in opposite order; session 61's transaction was rolled back.
The read finds rows through ix_email and then looks each one up in the table's main index; the write changes the main index first and then ix_email. Each ends up holding the lock the other needs next. It recurs whenever the two statements touch the same rows at the same time.
- Change rows through the primary key | Look up the primary key values first, then update or lock by primary key, so both statements lock the main index in the same order. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1213 and run the transaction again. | - | -

## EngineId("mysql") conversion: LockConversion
Two transactions read the same rows of shop.orders, then both tried to change them; session 61's transaction was rolled back.
Both took a shared lock to read, then asked for an exclusive lock to write. A shared lock lets the other reader in, so neither can upgrade: whoever asks second deadlocks. Typical of 'read, check, then update' code.
- Take the write lock when you read | Read the rows you are about to change with an update lock, or do the check and the change in one UPDATE … WHERE statement. | SELECT … FROM … WHERE … FOR UPDATE; | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1213 and run the transaction again. | - | -

## EngineId("sqlite") key lookup: KeyLookup
Key-lookup deadlock on shop.customers: a read through ix_email and a write to the same rows took their locks in opposite order; session 61's transaction was rolled back.
The read finds rows through ix_email and then looks each one up in the table's main index; the write changes the main index first and then ix_email. Each ends up holding the lock the other needs next. It recurs whenever the two statements touch the same rows at the same time.
- Change rows through the primary key | Look up the primary key values first, then update or lock by primary key, so both statements lock the main index in the same order. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLITE_BUSY and run the transaction again. | - | -

## EngineId("sqlite") conversion: LockConversion
Two transactions read the same rows of shop.orders, then both tried to change them; session 61's transaction was rolled back.
Both took a shared lock to read, then asked for an exclusive lock to write. A shared lock lets the other reader in, so neither can upgrade: whoever asks second deadlocks. Typical of 'read, check, then update' code.
- Take the write lock when you read | Read the rows you are about to change with an update lock, or do the check and the change in one UPDATE … WHERE statement. | SELECT … FROM … WHERE … FOR UPDATE; | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLITE_BUSY and run the transaction again. | - | -"#
        );
    }

    #[test]
    fn the_same_event_keeps_its_id() {
        let a =
            Deadlock::new("x", Some("t".into()), vec![process("p1", "61", true), process("p2", "64", false)], vec![]);
        let b =
            Deadlock::new("y", Some("t".into()), vec![process("p2", "64", false), process("p1", "61", true)], vec![]);
        assert_eq!(a.id, b.id);
    }
}
