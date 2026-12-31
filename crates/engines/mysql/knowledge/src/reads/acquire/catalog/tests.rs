use super::*;
use crate::reads::testing::Read;

use culprit_model::coverage::{SourceState, source_outcome};

mod replica_status;

fn index(table: &str, name: &str) -> Rec {
    Rec::from_values(vec![
        ("table_name", table.into()),
        ("index_name", name.into()),
        ("column_name", "id".into()),
        ("non_unique", 0u64.into()),
        ("index_type", "BTREE".into()),
    ])
}

fn size(table: &str, name: &str, pages: u64) -> Rec {
    Rec::from_values(vec![("t", table.into()), ("i", name.into()), ("pages", pages.into())])
}

fn table_engine(table: &str) -> Rec {
    Rec::from_values(vec![("name", table.into()), ("engine", "InnoDB".into())])
}

fn leaf(table: &str, part: Option<&str>, subpart: Option<&str>, native_table: &str) -> Rec {
    Rec::from_values(vec![
        ("name", table.into()),
        ("part", part.into()),
        ("subpart", subpart.into()),
        ("stats_schema", "shop".into()),
        ("native_table", native_table.into()),
    ])
}

fn usage(table: &str, name: &str, reads: u64) -> Rec {
    Rec::from_values(vec![("t", table.into()), ("i", name.into()), ("read_count", reads.into())])
}

fn dictionary_row(name: &str) -> Rec {
    Rec::from_values(vec![("dictionary_name", name.into())])
}

fn warning_count(warnings: u64) -> Rec {
    Rec::from_values(vec![("warnings", warnings.into())])
}

fn innodb_gap(coverage: Coverage) -> (SourceState, Option<String>) {
    let outcomes = coverage.outcomes();
    let outcome = source_outcome(&outcomes, sources::INNODB_STATISTICS.name).unwrap();
    (outcome.state, outcome.reason_text().map(str::to_owned))
}

fn table_row(name: &str) -> Rec {
    let mut row = vec![("name", name.into()), ("engine", "InnoDB".into()), ("has_pk", "1".into())];
    row.extend(["row_estimate", "data_bytes", "index_bytes"].map(|column| (column, Value::Null)));
    Rec::from_values(row)
}

fn shop() -> Probe {
    Probe { database: "shop".into(), ..crate::reads::acquire::probe::fixture(Flavor::Mysql, true) }
}

pub fn table(name: &str) -> TableStat {
    let rows = vec![Ok(vec![table_row(name)]), Ok(vec![]), Ok(vec![])];
    let mut tables =
        crate::reads::testing::complete(super::tables(&mut Read::with(rows), &shop(), &mut Coverage::default()));
    tables.as_mut().unwrap().pop().unwrap()
}

#[test]
fn a_table_without_its_counters_says_which_of_them_could_not_be_read() {
    let listed = || Ok(vec![table_row("orders")]);
    let writes = || {
        let counters = [("name", "orders".into()), ("inserts", 5u64.into()), ("updates", 6u64.into())];
        Ok(vec![Rec::from_values([counters.to_vec(), vec![("deletes", 7u64.into())]].concat())])
    };
    let scanned = || Ok(vec![Rec::from_values(vec![("name", "orders".into()), ("read_rows", 900u64.into())])]);
    let refused = || Err(CollectionStop::TimedOut.error());
    for (io, scans, unread) in [
        (writes(), scanned(), None),
        (refused(), scanned(), Some(sources::TABLE_WRITES)),
        (writes(), refused(), Some(sources::FULL_SCANS)),
    ] {
        let mut coverage = Coverage::default();
        let mut read = Read::with(vec![listed(), io, scans]);
        let tables = crate::reads::testing::complete(tables(&mut read, &shop(), &mut coverage)).unwrap();
        let [table] = tables.as_slice() else { panic!("the table is listed without its counters too") };
        let unread = unread.map(|source| source.name);
        assert_eq!(table.inserts, (unread != Some(sources::TABLE_WRITES.name)).then_some(5.0));
        assert_eq!(table.seq_rows_read, (unread != Some(sources::FULL_SCANS.name)).then_some(900.0));
        for source in [sources::TABLE_WRITES, sources::FULL_SCANS] {
            let state = source_outcome(&coverage.outcomes(), source.name).unwrap().state;
            let expected = if unread == Some(source.name) { SourceState::Unavailable } else { SourceState::Collected };
            assert_eq!(state, expected, "{}", source.name);
        }
    }
}

/// The catalog has `Stock` with the setting 2, and every counter is under `stock`. Without its counters the table and its index
/// would look as if nobody had ever used them.
#[test]
fn a_table_whose_counters_have_its_name_in_lower_case_keeps_them() {
    use crate::names::Spelling;
    let counted = |fields: &[(&str, u64)]| {
        let names = [("name", "stock".into()), ("t", "stock".into()), ("i", "By_Day".into())];
        let fields = fields.iter().map(|(name, value)| (*name, Value::from(*value)));
        Rec::from_values(names.into_iter().chain(fields).collect())
    };
    let on = |performance_schema: bool| Probe {
        database: "Shop".into(),
        spelling: Spelling::Folded("shop".into()),
        userstat: (!performance_schema).then_some(true),
        ..crate::reads::acquire::probe::fixture(Flavor::Mariadb, performance_schema)
    };
    let writes = counted(&[("inserts", 5), ("updates", 6), ("deletes", 7)]);
    let mut read =
        Read::with(vec![Ok(vec![table_row("Stock")]), Ok(vec![writes]), Ok(vec![counted(&[("read_rows", 9)])])]);
    let mut coverage = Coverage::default();
    let tables = crate::reads::testing::complete(tables(&mut read, &on(true), &mut coverage)).unwrap();
    assert_eq!(
        tables.iter().map(|t| (t.name.as_str(), t.inserts, t.seq_rows_read)).collect::<Vec<_>>(),
        [("Stock", Some(5.0), Some(9.0))]
    );
    let bound = read.queries.iter().map(|(_, values, _)| values[0].clone()).collect::<Vec<_>>();
    assert_eq!(bound, ["Shop", "shop", "shop"].map(Value::from), "the catalog and the counters by their own name");

    let writes = writes_by_table(&tables);
    let from_instruments = vec![Ok(vec![counted(&[("read_count", 3)])])];
    let from_userstat = vec![Ok(vec![counted(&[("changed", 18)])]), Ok(vec![counted(&[("rows_read", 3)])])];
    for (performance_schema, counters) in [(true, from_instruments), (false, from_userstat)] {
        // The list of indexes has the table once for each of them.
        let list = vec![index("Stock", "By_Day"), index("Stock", "By_Id")];
        let mut replies = vec![Ok(list), Ok(vec![table_engine("Stock")])];
        replies.extend(counters);
        let probe = on(performance_schema);
        let read = &mut Read::with(replies);
        let (indexes, missing) = crate::reads::testing::complete(indexes(read, "Shop", &probe, &writes)).unwrap();
        assert!(missing.is_none());
        let used = indexes.iter().filter(|index| index.name == "By_Day");
        let used = used.map(|index| (index.table.as_str(), index.reads, index.writes)).collect::<Vec<_>>();
        assert_eq!(used, [("Stock", Some(3.0), Some(18.0))], "{performance_schema}");
    }
}

/// The row of such a table says that it has no primary key, whatever it has.
#[test]
fn a_table_that_the_server_could_not_open_is_named_and_never_judged() {
    let unopened = table_row("orders").with_fields(&[("engine", Value::Null), ("has_pk", "0".into())]);
    let mut read = Read::with(vec![Ok(vec![table_row("customers"), unopened]), Ok(vec![]), Ok(vec![])]);
    let mut coverage = Coverage::default();
    let tables = crate::reads::testing::complete(tables(&mut read, &shop(), &mut coverage)).unwrap();
    assert_eq!(tables.iter().map(|table| table.name.as_str()).collect::<Vec<_>>(), ["customers"]);
    let outcomes = coverage.outcomes();
    let outcome = source_outcome(&outcomes, sources::TABLES.name).unwrap();
    assert_eq!(outcome.state, SourceState::Partial);
    assert!(outcome.reason_text().unwrap().contains("couldn't open the table orders"));
}

/// A login without the right on `performance_schema` still gets the tables. MySQL waits for the one that a change holds, and
/// then says this about it.
#[test]
fn a_table_of_mysql_that_could_not_be_opened_has_no_four_billion_rows() {
    let numbers = |rows: u64, data: u64| [("row_estimate", rows.into()), ("data_bytes", data.into())];
    let rows = vec![
        table_row("customers").with_fields(&numbers(20, 16_384)),
        table_row("orders").with_fields(&numbers(4_294_967_295, 0)),
    ];
    let denied = Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "no right on performance_schema"));
    let mut read = Read::with(vec![denied, Ok(rows), Ok(vec![]), Ok(vec![])]);
    let probe = Probe { version: "8.4.13".into(), ..shop() };
    let mut coverage = Coverage::default();
    let tables = crate::reads::testing::complete(tables(&mut read, &probe, &mut coverage)).unwrap();
    assert_eq!(
        tables.iter().map(|table| (table.name.as_str(), table.rows)).collect::<Vec<_>>(),
        [("customers", Some(20.0))]
    );
    let outcomes = coverage.outcomes();
    let said = source_outcome(&outcomes, sources::TABLES.name).unwrap().reason_text().unwrap();
    assert!(said.contains("couldn't open the table orders"), "{said}");
}

#[test]
fn innodb_statistics_that_could_not_be_read_are_a_gap() {
    let refused = || Err(CollectionStop::TimedOut.error());
    let leaves = || Ok(vec![leaf("orders", None, None, "orders")]);
    let analyzed =
        || Ok(vec![Rec::from_values(vec![("name", "orders".into()), ("analyzed", "2026-03-04T12:00:00Z".into())])]);
    let page = || Ok(vec![Rec::from_values(vec![("page", 4096u64.into())])]);
    let pages = || Ok(vec![size("orders", "PRIMARY", 3)]);
    for (replies, state, reason, last_analyze, bytes) in [
        (vec![leaves(), analyzed(), page(), pages()], SourceState::Collected, None, true, Some(12_288.0)),
        (vec![refused()], SourceState::Unavailable, Some(""), false, None),
        (
            vec![leaves(), refused(), page(), pages()],
            SourceState::Partial,
            Some("when each table was last analyzed"),
            false,
            Some(12_288.0),
        ),
        (vec![leaves(), analyzed(), refused()], SourceState::Partial, Some("the size of each index"), true, None),
    ] {
        crate::reads::testing::complete(async {
            let probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
            let mut catalog = Read::with(vec![Ok(vec![index("orders", "PRIMARY")]), Ok(vec![]), Ok(vec![])]);
            let (mut indexes, _) = indexes(&mut catalog, "shop", &probe, &HashMap::new()).await.unwrap();
            let mut tables = [table("orders")];
            let mut read = Read::with(replies);
            let mut coverage = Coverage::default();
            measure_innodb_catalog(&mut read, &probe, &mut tables, &mut indexes, &mut coverage).await;
            assert!(read.replies.is_empty());
            let (found, said) = innodb_gap(coverage);
            assert_eq!(found, state);
            assert_eq!(said.is_some(), reason.is_some());
            assert!(said.unwrap_or_default().contains(reason.unwrap_or_default()));
            assert_eq!(tables[0].last_analyze.is_some(), last_analyze);
            assert_eq!(indexes[0].size_bytes, bytes);
        });
    }
}

#[test]
fn innodb_statistics_need_the_connection_and_something_to_measure() {
    let probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
    let mut read = Read::with(vec![]);
    read.generation = None;
    let mut coverage = Coverage::default();
    crate::reads::testing::complete(measure_innodb_catalog(&mut read, &probe, &mut [], &mut [], &mut coverage));
    assert!(coverage.outcomes().is_empty());
    let mut tables = [table("orders")];
    crate::reads::testing::complete(measure_innodb_catalog(&mut read, &probe, &mut tables, &mut [], &mut coverage));
    assert!(read.queries.is_empty());
    assert_eq!(innodb_gap(coverage).0, SourceState::Unavailable);
}

#[test]
fn only_a_denied_performance_schema_read_offers_an_index_usage_grant() {
    use culprit_model::{AdviceDisclosure, Error, ErrorCode};
    use culprit_mysql_portable::PROFILE;

    crate::reads::testing::complete(async {
        for (instrumented, code, grant) in [
            (true, ErrorCode::PermissionDenied, true),
            (true, ErrorCode::Timeout, false),
            (true, ErrorCode::QueryFailed, false),
            (false, ErrorCode::PermissionDenied, false),
        ] {
            let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, instrumented);
            probe.userstat = Some(true);
            probe.user = r"o'brien\@host's".into();
            let mut read = Read::with(vec![
                Ok(vec![index("orders", "PRIMARY")]),
                Ok(vec![]),
                Err(Error::new(code, "usage unavailable")),
            ]);
            let (catalog, missing) = indexes(&mut read, "shop", &probe, &HashMap::new()).await.unwrap();
            assert_eq!(catalog.len(), 1);
            assert!(catalog[0].reads.is_none() && catalog[0].writes.is_none());
            let missing = missing.unwrap();
            assert_eq!(missing.capability, Capability::IndexUsage);
            assert!(missing.reason.source().is_some() && missing.reason.text().contains("usage unavailable"));
            assert!(missing.fix.is_none());
            assert_eq!(missing.action.is_some(), grant);
            if let Some(action) = missing.action {
                for level in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
                    assert_eq!(
                        action.sql.render(level, PROFILE.dialect(), PROFILE.grammar()).unwrap(),
                        r"GRANT SELECT ON performance_schema.* TO 'o''brien\\'@'host''s';"
                    );
                }
            }
        }
    });
}

#[test]
fn index_measurements_keep_case_distinct_tables_and_unambiguous_partitions() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
        probe.version = "8.0.18".into();
        let mut read = Read::with(vec![
            Ok(vec![
                index("Orders", "PRIMARY"),
                index("orders", "PRIMARY"),
                index("orders", "secondary"),
                index("ORDERS", "PRIMARY"),
                index("events", "PRIMARY"),
                index("events", "secondary"),
                index("orders#P#east", "PRIMARY"),
            ]),
            Ok(vec![
                table_engine("Orders"),
                table_engine("orders"),
                table_engine("ORDERS"),
                table_engine("events"),
                table_engine("orders#P#east"),
            ]),
            Ok(vec![
                usage("Orders", "primary", 12),
                usage("orders", "PRIMARY", 0),
                usage("orders", "secondary", 3),
                usage("orders", "secondary", 4),
                usage("events", "PRIMARY", 6),
            ]),
            Ok(vec![
                leaf("Orders", None, None, "Orders"),
                leaf("orders", Some("East"), None, "orders"),
                leaf("orders", Some("West"), None, "orders"),
                leaf("ORDERS", None, None, "ORDERS"),
                leaf("events", Some("Active"), Some("D#tail-1"), "events"),
                leaf("orders#P#east", None, None, "orders#P#east"),
            ]),
            Ok(vec![
                dictionary_row("shop/Orders"),
                dictionary_row("shop/orders#P#East"),
                dictionary_row("shop/orders#P#West"),
                dictionary_row("shop/ORDERS"),
                dictionary_row("shop/events#P#Active#SP#D@0023tail@002d1"),
                dictionary_row("shop/orders@0023P@0023east"),
            ]),
            Ok(vec![warning_count(0)]),
            Ok(vec![Rec::from_values(vec![("page", 4096u64.into())])]),
            Ok(vec![
                size("Orders", "PRIMARY", 2),
                size("orders#P#East", "primary", 3),
                size("orders#P#West", "PRIMARY", 5),
                size("orders#P#East", "secondary", 1), // west has no measurement.
                size("ORDERS#p#undeclared", "PRIMARY", 7),
                size("events#P#Active#SP#D#tail-1", "PRIMARY", 0),
                size("events#P#Active#SP#D#tail-1", "secondary", 1),
                size("events#P#Active#SP#D#tail-1", "secondary", 1),
                size("orders#P#east", "PRIMARY", 19),
            ]),
        ]);
        let counted = |name, inserts| {
            let (updates, deletes) = (Some(1.0), Some(0.0));
            TableStat { inserts: Some(inserts), updates, deletes, ..table(name) }
        };
        // A table without all of its counters has no number of writes, and it isn't zero.
        let tables = [counted("Orders", 3.0), counted("orders", 2.0), table("events")];
        let writes = writes_by_table(&tables);
        let (mut observed, note) = indexes(&mut read, "shop", &probe, &writes).await.unwrap();
        let mut coverage = Coverage::default();
        measure_innodb_catalog(&mut read, &probe, &mut [], &mut observed, &mut coverage).await;
        assert_eq!(innodb_gap(coverage), (SourceState::Collected, None));
        assert!(note.is_none());
        assert_eq!(observed.len(), 7);
        let metrics = |table, name| {
            let index = observed.iter().find(|index| index.table == table && index.name == name).unwrap();
            (index.size_bytes, index.reads, index.writes, index.is_clustered)
        };
        assert_eq!(metrics("Orders", "PRIMARY"), (Some(8192.0), Some(12.0), Some(4.0), true));
        assert_eq!(metrics("orders", "PRIMARY"), (Some(32768.0), Some(0.0), Some(3.0), true));
        assert_eq!(metrics("orders", "secondary"), (None, None, None, false));
        assert_eq!(metrics("ORDERS", "PRIMARY"), (None, None, None, true));
        assert_eq!(metrics("orders#P#east", "PRIMARY"), (Some(77824.0), None, None, true));
        assert_eq!(metrics("events", "PRIMARY"), (Some(0.0), Some(6.0), None, true));
        assert_eq!(metrics("events", "secondary"), (None, None, None, false));
        let (dictionary_query, parameters, limit) = &read.queries[4];
        assert!(dictionary_query.contains("information_schema.INNODB_TABLES"));
        assert!(dictionary_query.contains("SUBSTRING_INDEX(NAME, '/', 1) = CAST(? AS BINARY)"));
        assert_eq!(parameters, &[Value::from("shop")]);
        assert_eq!(*limit, culprit_model::limits::MAX_RESULT_ROWS);
        assert!(read.replies.is_empty());
    });
}

#[test]
fn visible_literal_cannot_use_the_global_stats_key_of_a_dictionary_partition() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
        probe.version = "8.4.0".into();
        let literal = "events#p#east";
        let mut read = Read::with(vec![
            Ok(vec![leaf(literal, None, None, literal), leaf("orders", None, None, "orders")]),
            Ok(vec![
                dictionary_row("shop/events@0023p@0023east"),
                dictionary_row("shop/events#p#east"),
                dictionary_row("shop/orders"),
            ]),
            Ok(vec![warning_count(0)]),
        ]);
        let (_, mut keys) = innodb_keys(&mut read, &probe, &mut Coverage::default()).await.unwrap().unwrap();
        keys.record(literal, "PRIMARY", Some(3));
        keys.record("orders", "PRIMARY", Some(7));
        assert_eq!(keys.unpartitioned_table(literal), None);
        assert_eq!(keys.bytes(literal, "PRIMARY", 4096), None);
        assert_eq!(keys.statistics_keys().collect::<Vec<_>>(), ["orders"]);
        assert_eq!(keys.unpartitioned_table("orders"), Some("orders"));
        assert_eq!(keys.bytes("orders", "PRIMARY", 4096), Some(7 * 4096));
    });
}

#[test]
fn a_missing_or_incomplete_dictionary_keeps_only_proven_plain_keys() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
        probe.version = "5.7.44".into();
        let reads = [
            vec![Err(crate::reads::native::invalid())],
            vec![Ok(vec![]), Ok(vec![warning_count(0)])],
            vec![
                Ok(vec![dictionary_row("shop/events#P#East"), dictionary_row("shop/orders")]),
                Ok(vec![warning_count(0)]),
            ],
            vec![
                Ok(vec![
                    dictionary_row("shop/events#P#East"),
                    dictionary_row("shop/events#P#West"),
                    dictionary_row("shop/orders"),
                ]),
                Ok(vec![warning_count(1)]),
            ],
            vec![
                Ok(vec![
                    dictionary_row("shop/events#P#East"),
                    dictionary_row("shop/events#P#West"),
                    dictionary_row("shop/events#P#North"),
                    dictionary_row("shop/orders"),
                ]),
                Ok(vec![warning_count(0)]),
            ],
        ];
        for mut replies in reads {
            replies.insert(
                0,
                Ok(vec![
                    leaf("orders", None, None, "orders"),
                    leaf("events", Some("East"), None, "events"),
                    leaf("events", Some("West"), None, "events"),
                ]),
            );
            let mut read = Read::with(replies);
            let mut coverage = Coverage::default();
            let (_, keys) = innodb_keys(&mut read, &probe, &mut coverage).await.unwrap().unwrap();
            let (state, reason) = innodb_gap(coverage);
            assert_eq!(state, SourceState::Partial);
            assert!(reason.unwrap().contains("InnoDB's names of partitions"));
            assert_eq!(keys.statistics_keys().collect::<Vec<_>>(), ["orders"]);
            assert!(read.queries[1].0.contains("information_schema.INNODB_SYS_TABLES"));
            assert!(read.replies.is_empty());
        }
    });
}

#[test]
fn a_plain_catalog_needs_no_dictionary_round_trip() {
    crate::reads::testing::complete(async {
        let mut read = Read::with(vec![Ok(vec![leaf("Orders", None, None, "orders")])]);
        let probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, true);
        let (_, keys) = innodb_keys(&mut read, &probe, &mut Coverage::default()).await.unwrap().unwrap();
        assert_eq!(keys.statistics_keys().collect::<Vec<_>>(), ["orders"]);
        assert_eq!(keys.unpartitioned_table("orders"), Some("Orders"));
        assert_eq!(read.queries.len(), 1);
    });
}

#[test]
fn a_unicode_schema_preserves_plain_statistics_with_or_without_partitioned_tables() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
        probe.database = "café".into();
        for partitioned in [false, true] {
            let mut rows = vec![leaf("orders", None, None, "orders")];
            if partitioned {
                rows.push(leaf("events", Some("East"), None, "events"));
            }
            let rows = rows
                .into_iter()
                .map(|row| row.with_fields(&[("stats_schema", Value::from(probe.database.as_str()))]))
                .collect();
            let mut replies = vec![Ok(rows)];
            if partitioned {
                replies.push(Err(crate::reads::native::invalid()));
            }
            let mut read = Read::with(replies);
            let (schema, mut keys) = innodb_keys(&mut read, &probe, &mut Coverage::default()).await.unwrap().unwrap();
            assert_eq!(schema, probe.database);
            assert_eq!(read.queries.len(), if partitioned { 2 } else { 1 });
            assert_eq!(keys.statistics_keys().collect::<Vec<_>>(), ["orders"]);
            assert_eq!(keys.unpartitioned_table("orders"), Some("orders"));
            keys.record("orders", "PRIMARY", Some(3));
            assert_eq!(keys.bytes("orders", "PRIMARY", 4096), Some(3 * 4096));
            assert_eq!(keys.bytes("events", "PRIMARY", 4096), None);
        }
    });
}

#[test]
fn unicode_and_device_names_keep_independent_partition_sizes_and_reject_a_literal_collision() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mysql, true);
        probe.database = "café".into();
        let rows = [
            leaf("aux", None, None, "aux"),
            leaf("café", None, None, "café"),
            leaf("events", Some("aux"), None, "events"),
            leaf("events", Some("café"), None, "events"),
            leaf("jobs", Some("aux"), None, "jobs"),
            leaf("jobs#P#aux", None, None, "jobs#P#aux"),
        ]
        .into_iter()
        .map(|row| row.with_fields(&[("stats_schema", Value::from("café"))]))
        .collect();
        let names = ["aux@@@", "caf@0p", "events#P#aux@@@", "events#P#caf@0p", "jobs#P#aux@@@", "jobs@0023P@0023aux"];
        let dictionary = names.into_iter().map(|name| dictionary_row(&format!("caf@0p/{name}"))).collect();
        let mut read = Read::with(vec![Ok(rows), Ok(dictionary), Ok(vec![warning_count(0)])]);
        let (schema, mut keys) = innodb_keys(&mut read, &probe, &mut Coverage::default()).await.unwrap().unwrap();
        assert_eq!(schema, "café");
        assert_eq!(read.queries[1].1, [Value::from("caf@0p")]);
        for (key, pages) in [("aux", 2), ("café", 7), ("events#P#aux", 3), ("events#P#café", 5), ("jobs#P#aux", 13)] {
            keys.record(key, "PRIMARY", Some(pages));
        }
        assert_eq!(keys.bytes("aux", "PRIMARY", 4096), Some(2 * 4096));
        assert_eq!(keys.bytes("café", "PRIMARY", 4096), Some(7 * 4096));
        assert_eq!(keys.bytes("events", "PRIMARY", 4096), Some(8 * 4096));
        assert_eq!(keys.bytes("jobs", "PRIMARY", 4096), None);
        assert_eq!(keys.bytes("jobs#P#aux", "PRIMARY", 4096), None);
    });
}

#[test]
fn dictionary_uses_the_physical_namespace_but_statistics_use_the_decoded_schema() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, true);
        probe.database = "Case-Shop".into();
        let topology = leaf("Events", Some("EaSt"), Some("Sub"), "events")
            .with_fields(&[("stats_schema", Value::from("case-shop"))]);
        let mut read = Read::with(vec![
            Ok(vec![topology]),
            Ok(vec![dictionary_row("case@002dshop/events#P#EaSt#SP#Sub")]),
            Ok(vec![warning_count(0)]),
        ]);
        let (schema, keys) = innodb_keys(&mut read, &probe, &mut Coverage::default()).await.unwrap().unwrap();
        // One schema for both views: first for the list of its InnoDB tables, then for their partitions.
        assert_eq!(read.queries[0].1, [Value::from("Case-Shop"), Value::from("Case-Shop")]);
        assert_eq!(read.queries[1].1, [Value::from("case@002dshop")]);
        assert_eq!(schema, "case-shop");
        let (_, values) = statistics_scope(&schema, keys.statistics_keys()).unwrap();
        assert_eq!(values, [Value::from("case-shop"), Value::from("events#P#EaSt#SP#Sub")]);
    });
}

#[test]
fn userstat_attributes_an_absent_index_to_zero_only_on_its_observed_table() {
    crate::reads::testing::complete(async {
        let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, false);
        probe.userstat = Some(true);
        let mut read = Read::with(vec![
            Ok(vec![index("Orders", "PRIMARY"), index("Orders", "secondary"), index("orders", "PRIMARY")]),
            Ok(vec![]),
            Ok(vec![Rec::from_values(vec![("t", "Orders".into()), ("changed", 4u64.into())])]),
            Ok(vec![Rec::from_values(vec![
                ("t", "Orders".into()),
                ("i", "PRIMARY".into()),
                ("rows_read", 7u64.into()),
            ])]),
        ]);
        let (observed, note) = indexes(&mut read, "shop", &probe, &HashMap::new()).await.unwrap();
        assert!(note.is_none());
        let counts: Vec<_> = observed
            .iter()
            .map(|index| (index.table.as_str(), index.name.as_str(), index.reads, index.writes))
            .collect();
        assert_eq!(
            counts,
            [
                ("Orders", "PRIMARY", Some(7.0), Some(4.0)),
                ("Orders", "secondary", Some(0.0), Some(4.0)),
                ("orders", "PRIMARY", None, None),
            ]
        );
    });
}
