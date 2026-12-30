use crate::{builtin_roster, builtin_subset, engine_ids};
use culprit_model::deadlock::{Deadlock, DeadlockPattern, DeadlockProcess, DeadlockResource, LockHolder};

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
    let roster = builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let mut d = Deadlock::new(
        "pasted",
        Some("2026-10-11T12:00:00Z".into()),
        vec![process("p1", "61", true), process("p2", "64", false)],
        vec![
            resource("keylock", "shop.customers", "ix_customers_email", ("p1", "S"), ("p2", "X")),
            resource("keylock", "shop.customers", "PK_customers", ("p2", "X"), ("p1", "S")),
        ],
    );
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let spec = owner.spec();
    culprit_model::deadlock::classify_in(spec, &mut d);
    assert_eq!(d.pattern, DeadlockPattern::KeyLookup);
    assert!(d.headline.starts_with("Key-lookup deadlock on shop.customers: a read through ix_customers_email"));
    assert!(d.headline.contains("session 61's transaction was rolled back"));
    assert!(d.fixes.iter().any(|f| f.finding.as_deref() == Some("config:read-committed-snapshot")));
    let fixes = d.present_fixes(culprit_model::AdvicePresentation::granted_for(owner)).unwrap();
    assert!(fixes.iter().any(|(_, sql)| sql.as_ref().is_some_and(|sql| sql.contains("[shop]"))));

    // A stored deadlock names the recorded database in the fix. Without one, only the capture of a single database
    // supports it.
    let row_versioning = |deadlock: &culprit_model::deadlock::Deadlock| {
        let fixes = deadlock.present_fixes(culprit_model::AdvicePresentation::granted_for(owner)).unwrap();
        let wanted = Some(culprit_model::deadlock::DeadlockFixKind::ReadCommittedSnapshot);
        fixes.into_iter().find(|(fix, _)| fix.kind == wanted).unwrap().1
    };
    for scope in [
        culprit_model::MeasurementScope::Server,
        culprit_model::MeasurementScope::Unknown,
        culprit_model::MeasurementScope::Database,
    ] {
        let mut stored = d.clone();
        culprit_model::deadlock::classify_retained_in(spec, &mut stored, scope);
        assert!(row_versioning(&stored).unwrap().contains("[shop]"), "{scope:?}");
        stored.processes.iter_mut().for_each(|process| process.database = None);
        culprit_model::deadlock::classify_retained_in(spec, &mut stored, scope);
        let unnamed = row_versioning(&stored);
        assert_eq!(unnamed.is_some(), scope == culprit_model::MeasurementScope::Database, "{scope:?}");
        assert!(unnamed.is_none_or(|sql| sql.contains("[database]")), "{scope:?}");
    }
}

#[test]
fn opposite_order_conversion_and_parallelism() {
    let roster = builtin_roster();
    let mssql_profile = roster.require(&engine_ids::MSSQL).unwrap().spec();
    let mut d = Deadlock::new(
        "pasted",
        None,
        vec![process("p1", "61", true), process("p2", "64", false)],
        vec![
            resource("keylock", "shop.orders", "PK_orders", ("p1", "X"), ("p2", "X")),
            resource("keylock", "shop.customers", "PK_customers", ("p2", "X"), ("p1", "X")),
        ],
    );
    culprit_model::deadlock::classify_in(mssql_profile, &mut d);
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
    let mysql_profile = roster.require(&engine_ids::MYSQL).unwrap().spec();
    culprit_model::deadlock::classify_in(mysql_profile, &mut c);
    assert_eq!(c.pattern, DeadlockPattern::LockConversion);
    assert!(
        culprit_model::present_advice(
            c.fixes[0].sql.as_ref().unwrap(),
            culprit_model::AdviceDisclosure::Granted,
            mysql_profile.dialect(),
            mysql_profile.grammar(),
        )
        .unwrap()
        .contains("FOR UPDATE")
    );

    let mut p = Deadlock::new(
        "pasted",
        None,
        vec![process("p1", "70", false), process("p2", "70", false)],
        vec![DeadlockResource { id: "e".into(), kind: "exchangeEvent".into(), ..Default::default() }],
    );
    culprit_model::deadlock::classify_in(mssql_profile, &mut p);
    assert_eq!(p.pattern, DeadlockPattern::Parallelism);
}

#[test]
fn parallelism_requires_a_native_wait_or_a_shared_observed_session() {
    let roster = builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap().spec();
    let mut graph = Deadlock::new("pasted", None, vec![process("p1", "70", false), process("p2", "70", false)], vec![]);
    let classify = |graph: &mut Deadlock| {
        culprit_model::deadlock::classify_in(owner, graph);
        graph.pattern
    };
    assert_eq!(classify(&mut graph), DeadlockPattern::Parallelism);
    graph.processes[1].session = None;
    for _ in 0..2 {
        assert_eq!(classify(&mut graph), DeadlockPattern::Cycle);
        assert!(graph.fixes.iter().all(|fix| fix.finding.is_none()));
        graph.processes.reverse();
    }
    for process in &mut graph.processes {
        process.session = Some(" ".into());
    }
    assert_eq!(classify(&mut graph), DeadlockPattern::Cycle);
    graph.resources.push(DeadlockResource { kind: "exchangeEvent".into(), ..Default::default() });
    assert_eq!(classify(&mut graph), DeadlockPattern::Parallelism);
}

/// Every pattern, with and without a victim, a session or tables, as each engine words it.
fn every_case() -> Vec<(&'static str, Deadlock)> {
    let held = |kind: &str, object: Option<&str>, index: Option<&str>, holder: &str, waiter: &str| DeadlockResource {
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
            Deadlock::new("pasted", None, two(true), vec![held("objectlock", Some("shop.orders"), None, "p1", "p2")]),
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
            "cycle, and a session without a lock",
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
    let roster = builtin_roster();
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
    for engine in [engine_ids::MSSQL, engine_ids::POSTGRES, engine_ids::YUGABYTE, engine_ids::MYSQL, engine_ids::SQLITE]
    {
        // Every pattern on SQL Server; elsewhere the cases whose fixes are the engine's own.
        for (name, case) in every_case()
            .into_iter()
            .filter(|(name, _)| engine == engine_ids::MSSQL || matches!(*name, "key lookup" | "conversion"))
        {
            let mut d = case.clone();
            let spec = roster.require(&engine).unwrap().spec();
            culprit_model::deadlock::classify_in(spec, &mut d);
            out.push(format!("\n## {engine:?} {name}: {:?}\n{}\n{}", d.pattern, d.headline, d.explanation));
            for fix in &d.fixes {
                let rendered = fix.sql.as_ref().map(|sql| {
                    culprit_model::present_advice(
                        sql,
                        culprit_model::AdviceDisclosure::Granted,
                        spec.dialect(),
                        spec.grammar(),
                    )
                    .unwrap()
                });
                out.push(format!(
                    "- {} | {} | {} | {}",
                    fix.title,
                    fix.detail,
                    rendered.as_deref().unwrap_or("-"),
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
The server turned thousands of row locks into one lock on the whole table to save memory. That table lock blocks everyone touching the table, so an otherwise harmless overlap became a cycle.
- Change fewer rows per statement | Modify in batches (for example 2,000 rows at a time) and index the WHERE columns, so the server keeps row locks instead of locking the whole table. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") parallelism: Parallelism
A parallel query deadlocked with its own threads; the server broke the cycle, but the query lost time.
Threads of the same parallel plan exchange rows and waited on each other. These are usually a symptom of a plan that goes parallel when it shouldn't (a scan that an index would avoid).
- Fix the plan that goes parallel | Find the query in Queries: usually a scan an index would avoid. As a stopgap, OPTION (MAXDOP 1) on that query, or raise cost threshold for parallelism if it is still 5. | - | config:cost-threshold-for-parallelism

## EngineId("mssql") cycle, and a session without a lock: Cycle
2 transactions waited on each other in a cycle on shop.a; session 61's transaction was rolled back.
Each transaction holds a lock the next one needs. Consistent access order and shorter transactions break most cycles. At least one session in this report holds none of these locks and waits for none of them. It may belong to another deadlock of the same moment.
- Touch tables and rows in the same order everywhere | Make every code path that changes shop.a do it in one order (for example, always the parent row first, and rows sorted by key). Then the second transaction waits instead of deadlocking. | - | -
- Keep transactions short | Do reads, validation and outside calls before the transaction starts; hold locks only for the writes. | - | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch error 1205 and run the transaction again. | - | -

## EngineId("mssql") cycle, nothing named: Cycle
2 transactions waited on each other in a cycle on the same data.
Each transaction holds a lock the next one needs. Consistent access order and shorter transactions break most cycles. At least one session in this report holds none of these locks and waits for none of them. It may belong to another deadlock of the same moment.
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
- Take the write lock when you read | Read the rows you are about to change with an update lock, or do the check and the change in one UPDATE … WHERE statement. | BEGIN IMMEDIATE; | -
- Retry the victim | A deadlock victim can be retried safely; the application should catch SQLITE_BUSY and run the transaction again. | - | -"#
    );
}

/// Two participants that locked each other's transactions in opposite order with no table named, so the
/// explanation tells the story by the statements they ran.
fn who_ran_what(first: &str, second: &str) -> Deadlock {
    let lock = |id: &str, holder: &str, waiter: &str| DeadlockResource {
        id: id.into(),
        kind: "transaction".into(),
        object: None,
        index: None,
        holders: vec![LockHolder { process: holder.into(), mode: Some("X".into()) }],
        waiters: vec![LockHolder { process: waiter.into(), mode: Some("X".into()) }],
    };
    let mut a = process("p1", "539", true);
    a.statement = Some(first.into());
    let mut b = process("p2", "545", false);
    b.statement = Some(second.into());
    Deadlock::new(
        "pasted",
        Some("2026-10-25T03:30:00Z".into()),
        vec![a, b],
        vec![lock("r1", "p1", "p2"), lock("r2", "p2", "p1")],
    )
}

#[test]
fn a_shared_graph_names_its_participants_and_hides_its_values() {
    let roster = builtin_roster();
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let mut graph = who_ran_what("SELECT 'PRIVATE_value'", "DELETE FROM orders");
    graph.id = "PRIVATE_graph".into();
    graph.at = Some("PRIVATE_timestamp".into());
    graph.source = "system_health".into();
    for (index, process) in graph.processes.iter_mut().enumerate() {
        process.id = format!("process{index}af4e8c8");
        process.session = Some(format!("5{index}"));
        process.login = Some(format!("reader{index}").into());
        process.host = Some(format!("app-{index}").into());
        // As a record has it that was stored before a client's name was cleaned as it is read.
        process.application = serde_json::from_value(format!("billing-{index};Pwd=PRIVATE_password").into()).unwrap();
        process.database = Some("shop".into());
        process.isolation = Some("PRIVATE_isolation".into());
        process.wait_mode = Some("PRIVATE_wait".into());
    }
    let participants = graph.processes.clone();
    for (index, resource) in graph.resources.iter_mut().enumerate() {
        // SQL Server puts the hash of a row's key here, and PostgreSQL the row's place.
        resource.id = format!("KEY: 7:72057594043432960 (PRIVATE_key_{index})");
        resource.holders[0].process = participants[index].id.clone();
        resource.waiters[0].process = participants[1 - index].id.clone();
        resource.holders[0].mode = Some("PRIVATE_mode".into());
    }
    graph.resources[0].kind = "PRIVATE_kind".into();
    culprit_model::deadlock::classify_in(engine.spec(), &mut graph);
    graph.fixes[0].finding = Some("PRIVATE_finding".into());
    let report = culprit_model::deadlock::DeadlockReport {
        note: Some(culprit_model::LocalizedText::engine("PRIVATE_note")),
        counted_since: Some("PRIVATE_since".into()),
        source: "the event file".into(),
        deadlocks: vec![graph.clone()],
        ..Default::default()
    };
    let granted =
        culprit_model::present_json_value(&report, culprit_model::AdvicePresentation::granted_for(engine)).unwrap();
    let public =
        culprit_model::present_json_value(&report, culprit_model::AdvicePresentation::redacted_for(engine)).unwrap();
    assert_eq!(granted["deadlocks"][0]["resources"][0]["kind"], "PRIVATE_kind");
    assert_eq!(granted["note"], serde_json::json!({"text": "PRIVATE_note"}));
    assert!(!public.to_string().contains("PRIVATE_"), "{public}");
    assert_eq!([&public["source"], &public["deadlocks"][0]["source"]], ["the event file", "system_health"]);
    culprit_model::deadlock::redact_in(&mut graph, engine.spec());
    for (index, (shared, process)) in graph.processes.iter().zip(&participants).enumerate() {
        assert_eq!(shared.id, process.id);
        assert_eq!(shared.session, process.session);
        assert_eq!(shared.login.as_deref(), Some(&*format!("reader{index}")));
        assert_eq!(shared.host.as_deref(), Some(&*format!("app-{index}")));
        assert_eq!(shared.application.as_deref(), Some(&*format!("billing-{index};Pwd=…")));
        assert_eq!(shared.database.as_deref(), Some("shop"));
        assert_eq!(public["deadlocks"][0]["processes"][index], serde_json::to_value(shared).unwrap());
        assert!(graph.explanation.contains(shared.session.as_deref().unwrap()), "{}", graph.explanation);
    }
    assert_eq!(graph.resources[0].holders[0].process, participants[0].id);
    assert_eq!(graph.resources[0].waiters[0].process, participants[1].id);
    assert_eq!([&*graph.resources[0].id, &*graph.resources[1].id], ["r1", "r2"]);
    assert_eq!(graph.resources[1].kind, "transaction");
    let once = serde_json::to_string(&graph).unwrap();
    assert!(!once.contains("PRIVATE_"), "{once}");
    culprit_model::deadlock::redact_in(&mut graph, engine.spec());
    assert_eq!(serde_json::to_string(&graph).unwrap(), once);
}

#[test]
fn catalog_lists_are_refused_in_deadlock_sql_participant_and_prose_slots() {
    use culprit_model::i18n::{Message, MessageValue};
    let roster = builtin_roster();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let mut original = who_ran_what("SELECT 'secret'", "UPDATE t SET i = 1");
    culprit_model::deadlock::classify_in(engine.spec(), &mut original);
    let read = |graph: &Deadlock| {
        let wire = serde_json::to_string(graph).unwrap();
        culprit_model::with_engine_advice_fragments(engine, || serde_json::from_str::<Deadlock>(&wire))
    };
    assert_eq!(read(&original).unwrap(), original);
    let pair = Message::catalog(
        culprit_model::catalog_key!("common.list.pair"),
        &[("first", MessageValue::Text("PRIVATE_nested".into())), ("last", MessageValue::Text("orders".into()))],
    );
    let check = |mut graph: Deadlock| {
        assert!(serde_json::to_string(&graph).unwrap().contains("PRIVATE_nested"));
        assert!(read(&graph).is_err());
        let public =
            culprit_model::present_json_value(&graph, culprit_model::AdvicePresentation::redacted_for(engine)).unwrap();
        assert!(!public.to_string().contains("PRIVATE_nested"));
        culprit_model::deadlock::redact_in(&mut graph, engine.spec());
        assert!(!serde_json::to_string(&graph).unwrap().contains("PRIVATE_nested"));
        assert_eq!(read(&graph).unwrap(), graph);
    };
    for name in ["first_sql", "second_sql", "first", "second"] {
        let mut graph = original.clone();
        let explanation = graph.messages.explanation.as_mut().unwrap();
        let Message::Catalog { arguments, .. } = explanation else { panic!("expected recorded explanation") };
        let Some(MessageValue::Message(story)) = arguments.get_mut("story") else { panic!("expected story") };
        let Message::Catalog { arguments, .. } = story.as_mut() else { panic!("expected recorded story") };
        *arguments.get_mut(name).unwrap() = MessageValue::Message(Box::new(pair.clone()));
        graph.explanation = explanation.render();
        check(graph);
    }
    let mut graph = original.clone();
    graph.messages.headline = Some(pair.clone());
    graph.headline = pair.render();
    check(graph);
    let mut graph = original;
    let fix = &mut graph.fixes[0];
    fix.messages.detail = Some(pair.clone());
    fix.detail = pair.render();
    check(graph);
}

/// The story's two statement arguments as the recorded explanation holds them.
fn story_sql(d: &Deadlock) -> [String; 2] {
    use culprit_model::i18n::{Message, MessageValue};
    let Some(Message::Catalog { arguments, .. }) = &d.messages.explanation else {
        panic!("a who-ran-what explanation is a recorded catalog message: {:?}", d.messages.explanation)
    };
    let Some(MessageValue::Message(story)) = arguments.get("story") else {
        panic!("the explanation carries the story: {arguments:?}")
    };
    let Message::Catalog { arguments, .. } = story.as_ref() else {
        panic!("the story is a recorded catalog message: {story:?}")
    };
    ["first_sql", "second_sql"].map(|name| match arguments.get(name) {
        Some(MessageValue::Text(text)) => text.clone(),
        other => panic!("story argument {name} is text: {other:?}"),
    })
}

/// R49b-H2 (`leak-corpus.md`): at a redacted level the who-ran-what story quotes each participant's statement as a
/// clip of the whole statement after redaction, cut between tokens, never as a raw clip redacted afterwards. A
/// secret across the clip position leaves no fragment, and no quoted name or masked literal is cut in half, on
/// every engine.
#[test]
fn a_redacted_story_clips_the_redacted_statement_at_a_token_boundary() {
    use engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};

    let roster = builtin_roster();
    let engines = [MSSQL, MYSQL, POSTGRES, YUGABYTE, CLICKHOUSE, SQLITE];
    let collapsed = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let other = "UPDATE t SET k = k WHERE k IS NULL";
    let redact = |id: &culprit_model::EngineId, first: &str| -> (Deadlock, String) {
        let spec = roster.require(id).unwrap().spec();
        let mut d = who_ran_what(first, other);
        culprit_model::deadlock::classify_in(spec, &mut d);
        culprit_model::deadlock::redact_in(&mut d, spec);
        let clips = story_sql(&d);
        for (clip, process) in clips.iter().zip(&d.processes) {
            let statement = collapsed(process.statement.as_deref().expect("a redacted statement"));
            assert!(clip.chars().count() <= 60, "{id:?}: the clip is longer than the story allows: {clip}");
            match clip.strip_suffix('…') {
                Some(kept) if *clip != statement => assert!(
                    statement.starts_with(kept),
                    "{id:?}: clip {clip:?} is not cut from the redacted statement {statement:?}"
                ),
                _ => assert_eq!(*clip, statement, "{id:?}: an unclipped story quotes the whole redacted statement"),
            }
            assert_eq!(clip.matches('\'').count() % 2, 0, "{id:?}: clip {clip:?} cuts a masked literal");
            assert_eq!(clip.matches("/*").count(), clip.matches("*/").count(), "{id:?}: clip {clip:?} cuts a comment");
            assert!(d.explanation.contains(clip.as_str()), "{id:?}: {clip:?} is not in {}", d.explanation);
        }
        let once = serde_json::to_vec(&d).unwrap();
        culprit_model::deadlock::redact_in(&mut d, spec);
        assert_eq!(serde_json::to_vec(&d).unwrap(), once, "{id:?}: a second redaction pass changed {first:?}");
        let [first_clip, _] = clips;
        (d, first_clip)
    };
    let padded = |start: usize, marker: &str| format!("SELECT {}={marker} FROM t", "p".repeat(start - 8));

    let three_part = "SELECT a, b, c, d, e, f, g, h, i, j, k FROM canary_secret_db.public.orders WHERE x = 1";
    let uuid = padded(50, "deadbeef-1234-5678-9abc-def012345678");
    let dollar = padded(55, "$secret_tag$body$secret_tag$");
    for id in &engines {
        let (d, clip) = redact(id, three_part);
        assert!(!clip.contains("canary_secret"), "{id:?}: the story clip shows part of the database name: {clip}");
        assert!(!d.explanation.contains("canary_secret"), "{id:?}: {}", d.explanation);
        let (_, clip) = redact(id, &uuid);
        assert!(
            !clip.chars().any(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{id:?}: the story clip shows part of the UUID: {clip}"
        );
    }
    for id in [&POSTGRES, &YUGABYTE] {
        let (_, clip) = redact(id, &dollar);
        for fragment in ["sec", "ecr", "cre", "ret", "et_", "t_t", "_ta", "tag", "bod", "ody"] {
            assert!(!clip.contains(fragment), "{id:?}: the story clip shows part of the dollar quote: {clip}");
        }
    }

    fn shows_q_or_z(clip: &str) -> bool {
        clip.contains(['q', 'z'])
    }
    fn shows_hex(clip: &str) -> bool {
        clip.chars().any(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    }
    fn shows_digit(clip: &str) -> bool {
        clip.chars().any(|c| c.is_ascii_digit())
    }
    fn shows_part_of_the_name(clip: &str) -> bool {
        shows_q_or_z(clip) && !clip.contains("qz zq qz")
    }
    type ClipMarker = (&'static str, Vec<culprit_model::EngineId>, fn(&str) -> bool);
    let markers: [ClipMarker; 8] = [
        ("'qzqzqzqzqzqzqzqzqzqz'", engines.to_vec(), shows_q_or_z),
        ("deadbeef-1234-5678-9abc-def012345678", engines.to_vec(), shows_hex),
        ("98765432109876543210", engines.to_vec(), shows_digit),
        ("/* qzqz qzqz */", engines.to_vec(), shows_q_or_z),
        ("$qz_tag$qzqzqz$qz_tag$", vec![POSTGRES, YUGABYTE], shows_q_or_z),
        ("\"qz zq qz\"", vec![POSTGRES, YUGABYTE, CLICKHOUSE], shows_part_of_the_name),
        ("[qz zq qz]", vec![MSSQL], shows_part_of_the_name),
        ("`qz zq qz`", vec![MYSQL, SQLITE], shows_part_of_the_name),
    ];
    for (_, _, shows_fragment) in &markers {
        assert!(!shows_fragment(&padded(9, "?")), "the filler itself looks like no marker");
    }
    for (marker, owners, shows_fragment) in &markers {
        let len = marker.chars().count();
        for offset in 50..=70 {
            for start in [offset, offset - len / 2, offset + 1 - len] {
                for id in owners {
                    let (_, clip) = redact(id, &padded(start, marker));
                    assert!(
                        !shows_fragment(&clip),
                        "{id:?}: marker {marker} starting at {start} leaves a fragment in the story clip {clip}"
                    );
                }
            }
        }
    }
}
