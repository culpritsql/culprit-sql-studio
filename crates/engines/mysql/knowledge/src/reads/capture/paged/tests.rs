use super::*;
use crate::{catalog::Kind, digest_history::DigestDefinition};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, NativeQueryIdentity,
    catalog::NativeCatalogDefinition,
    plan::{DefinitionPayload, PayloadUnavailable},
};

fn header(kind: MysqlSnapshotKind) -> MysqlPagedHeader {
    let read = PagedRead::new(kind, &CollectionBudget::default());
    MysqlPagedHeader {
        kind: read.kind,
        database: DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 3306, None),
        observed_from: "2026-01-02T03:04:05Z".into(),
        recipes: read.declared,
        execution: None,
        settings: None,
    }
}

fn measured(kind: Kind, database: &str) -> MysqlSnapshotRow {
    let catalog = NativeCatalogDefinition {
        identity: NativeIdentity::new("orders").qualified("schema", database),
        object_type: kind.object_type().into(),
        properties: Default::default(),
        definition: None,
        predicate: None,
        digests: Default::default(),
    };
    MysqlSnapshotRow::Catalog(kind, catalog.measured(MeasurementScope::Database, vec![]))
}

#[test]
fn shared_metadata_view_cannot_substitute_sequences_for_tables_or_a_different_schema() {
    let tables = header(MysqlSnapshotKind::Catalog(Kind::Tables));
    let source = Kind::Tables.source();
    assert_eq!(source, Kind::Sequences.source());
    assert!(tables.accepts(source, &measured(Kind::Tables, "shop")));
    assert!(!tables.accepts(source, &measured(Kind::Sequences, "shop")));
    assert!(!tables.accepts(source, &measured(Kind::Tables, "archive")));
    assert!(!tables.accepts(Kind::Columns.source(), &measured(Kind::Tables, "shop")));
    let read = PagedRead::new(tables.kind, &CollectionBudget::default());
    assert!(read.require_selected(Recipe::Catalog(Kind::Tables)).is_ok());
    assert!(read.require_selected(Recipe::Catalog(Kind::Sequences)).is_err());
}

#[test]
fn one_statistics_selection_admits_exactly_the_index_and_histogram_sources() {
    let statistics = header(MysqlSnapshotKind::Catalog(Kind::Statistics));
    let kinds = [Kind::Statistics, Kind::Histograms];
    assert_eq!(statistics.sources().collect::<Vec<_>>(), kinds.map(Kind::source));
    for kind in kinds {
        assert!(statistics.accepts(kind.source(), &measured(kind, "shop")));
    }
    assert_eq!(Kind::Statistics.source(), Kind::Indexes.source());
    assert!(!statistics.accepts(Kind::Statistics.source(), &measured(Kind::Indexes, "shop")));
}

#[test]
fn digest_rows_must_belong_to_the_selected_database_and_native_question() {
    let definition = |schema: &str| {
        MysqlSnapshotRow::StatementDefinition(DigestDefinition {
            identity: NativeQueryIdentity {
                query_id: "0123456789abcdef0123456789abcdef".into(),
                qualifiers: [("schema".into(), schema.into())].into(),
            },
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            source_text_bytes: None,
        })
    };
    let selected = header(MysqlSnapshotKind::StatementDefinitions);
    let counters = header(MysqlSnapshotKind::StatementCounters);
    assert_eq!(counters.partition(), culprit_protocol::SourcePartition::Target);
    assert!(matches!(counters.kind(), MysqlSnapshotKind::StatementCounters));
    let source = native::statements::SOURCE;
    assert!(selected.accepts(source, &definition("shop")));
    assert!(!selected.accepts(source, &definition("archive")));
    assert!(!counters.accepts(source, &definition("shop")));
}

#[test]
fn operational_rows_follow_their_native_source_and_selected_schema() {
    use native::operational::Kind as Operation;

    let selected = header(MysqlSnapshotKind::Operational);
    let native_row = |kind: Operation, fields| {
        MysqlSnapshotRow::Operational(kind.decode(&Rec::from_values(fields), "shop", Flavor::Mysql, None).unwrap())
    };
    let wait = native_row(
        Operation::Waits,
        vec![("event", "wait/io/file/innodb/innodb_data_file".into()), ("tasks", 1u32.into()), ("timed", "NO".into())],
    );
    assert!(selected.accepts(Operation::Waits.source(), &wait));
    assert!(!selected.accepts(Operation::Files.source(), &wait));
    assert!(!header(MysqlSnapshotKind::Cleanup).accepts(Operation::Transactions.source(), &wait));

    let mut table = native_row(
        Operation::Tables,
        vec![
            ("name", "orders".into()),
            ("fetches", 1u32.into()),
            ("inserts", 0u32.into()),
            ("updates", 0u32.into()),
            ("deletes", 0u32.into()),
        ],
    );
    assert!(selected.accepts(Operation::Tables.source(), &table));
    let MysqlSnapshotRow::Operational(set) = &mut table else { unreachable!() };
    set.identity.qualifiers.insert("schema".into(), "archive".into());
    assert!(!selected.accepts(Operation::Tables.source(), &table));
}

#[test]
fn an_unmeasured_member_counter_keeps_its_status_identity_on_a_native_page() {
    use native::operational::Kind as Operation;
    let member = crate::instance::resource(Flavor::Mysql, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
    let row = Rec::from_values(vec![("variable_name", crate::operations::REFUSALS.into()), ("value", Value::Null)]);
    let set = Operation::Status.decode(&row, "shop", Flavor::Mysql, Some(&member)).unwrap();
    assert!(set.counters.is_empty());
    let reading = MysqlSnapshotRow::Operational(set);
    let selected = header(MysqlSnapshotKind::Operational);
    assert!(selected.accepts(Operation::Status.source(), &reading));
    assert!(!selected.accepts(Operation::InnoDb.source(), &reading));
}

/// Two answers are of one server only if the server names itself and the driver knows its session. Without both, a capture
/// says nothing about its server instead of something that nobody has checked.
#[test]
fn a_capture_names_its_server_only_if_the_server_and_the_session_are_known() {
    let member = crate::instance::resource(Flavor::Mysql, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
    for (member, session, names_it) in
        [(Some(&member), Some(7), true), (Some(&member), None, false), (None, Some(7), false), (None, None, false)]
    {
        for (asked, kind) in [("settings", MysqlSnapshotKind::Settings), ("counters", MysqlSnapshotKind::Operational)] {
            let meta = Metadata { member: member.cloned(), ..native::activity::test_support::metadata() };
            let mut read = PagedRead::new(kind, &CollectionBudget::default());
            let context = read.bind_owner(&meta, None, session, session).unwrap();
            assert_eq!(context.is_some(), names_it, "{asked} {member:?} {session:?}");
            // Whose settings they are, only the settings say.
            let product = names_it && kind == MysqlSnapshotKind::Settings;
            assert_eq!(read.settings_frame(&meta).is_some(), product, "{asked} {member:?} {session:?}");
        }
    }
}

/// A list of indexes that reached its limit of rows didn't come to the tables after its last one. So nobody knows whether the
/// server could open them, and only one before that is missing because it was locked.
/// The reads of both lists were approved with parts of this size.
#[test]
fn one_statement_is_about_500_tables() {
    use culprit_protocol::list_parts::{Ask, ListInParts, Took};
    let mut list = ListInParts::new(list_limits(&CATALOG_LIMIT));
    let took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(1) };
    list.tables((0..1_200).collect(), took);
    let parts = std::iter::from_fn(|| {
        let Some(Ask::Between(first, last)) = list.ask() else { return None };
        let part = last - first + 1;
        list.complete(took);
        Some(part)
    });
    assert_eq!(parts.collect::<Vec<_>>(), [500, 500, 200]);
}

#[test]
fn a_cut_list_names_no_table_that_it_did_not_come_to() {
    use super::table_list::TableList;
    use crate::reads::session::FOUND_LOCKED;
    use culprit_model::coverage::{SourcePart, UnopenedTables};
    use culprit_protocol::list_parts::Took;

    let index_of = |table: &str, columns: u64| {
        let column = |seq: u64| {
            Rec::from_values(vec![
                ("table_name", table.into()),
                ("index_name", "PRIMARY".into()),
                ("non_unique", "0".into()),
                ("seq", seq.to_string().into()),
                ("column_name", format!("part_{seq}").into()),
                ("collation", "A".into()),
                ("sub_part", Value::Null),
                ("index_type", "BTREE".into()),
                ("visible", "YES".into()),
                ("cardinality", 5_u64.into()),
            ])
        };
        (1..=columns).map(column).collect::<Vec<_>>()
    };
    let unopened = |saved: usize, columns: u64, locked: usize| {
        let limits = ListLimits {
            statement: Duration::from_secs(1),
            read: Duration::from_secs(15),
            statements: 20,
            part: PART,
            rows: saved,
            slow_statement: SlowStatement::EndsTheList,
        };
        let took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(1) };
        let mut list = TableList::new(Kind::Indexes, true, limits);
        let names = ["a", "b", "c", "d"].map(|name| Rec::from_values(vec![("name", name.into())]));
        list.rows(names.into(), true, "shop").unwrap();
        list.complete(took, &[]);
        let answer = ["a", "c"].into_iter().flat_map(|table| index_of(table, columns)).collect();
        list.rows(answer, true, "shop").unwrap();
        list.complete(took, &vec![FOUND_LOCKED; locked]);
        list.part()
    };
    let without = |names: &[&str]| UnopenedTables::new(names.len() as u64, names.iter().map(ToString::to_string));
    // Four rows of the server for each index, and one more than it saves: eight rows are the limit.
    let Some(SourcePart::WithoutUnopened { tables, rest: Some(_) }) = unopened(1, 4, 1) else { panic!("a cut list") };
    assert_eq!(tables, without(&["b"]), "the list ended at c");
    let Some(SourcePart::WithoutUnopened { tables, .. }) = unopened(100, 4, 2) else { panic!("a list to its end") };
    assert_eq!(tables, without(&["b", "d"]));
}

/// A server that ignores the case of names has the counters of `Shop` under `shop`, and MariaDB also its routines.
#[test]
fn each_source_is_asked_for_the_name_that_its_list_has() {
    use crate::names::Spelling;
    use native::operational::Kind as Operational;
    let mut meta = native::activity::test_support::metadata();
    meta.connection.database_name = "Shop".into();
    let name = |meta: &Metadata, recipe: Recipe| recipe.database(&meta.connection).map(str::to_owned).ok();
    let sources = [
        Recipe::Statements,
        Recipe::Definitions,
        Recipe::Operational(Operational::Tables),
        Recipe::Catalog(Kind::Histograms),
        Recipe::Catalog(Kind::Objects),
        Recipe::Catalog(Kind::Tables),
        Recipe::Operational(Operational::Waits),
    ];
    let (stored, folded) = (Some("Shop"), Some("shop"));
    for (flavor, spelling, expected) in [
        (Flavor::Mysql, Spelling::Stored, [stored; 7]),
        (Flavor::Mysql, Spelling::Folded("shop".into()), [folded, folded, folded, folded, stored, stored, stored]),
        (Flavor::Mariadb, Spelling::Folded("shop".into()), [None, None, folded, folded, folded, stored, stored]),
        (Flavor::Mariadb, Spelling::RareLetter, [None, None, None, None, None, stored, stored]),
    ] {
        (meta.connection.flavor, meta.connection.spelling) = (flavor, spelling);
        let names = sources.map(|source| name(&meta, source));
        assert_eq!(names.each_ref().map(Option::as_deref), expected, "{:?}", meta.connection.spelling);
    }

    // The counters of tables are one source among others, and the others are read. The statements are the whole read.
    let of_tables = Recipe::Operational(Operational::Tables);
    assert!(matches!(of_tables.scope(&meta), SnapshotScope::Unavailable { .. }));
    let read = |kind| PagedRead::new(kind, &CollectionBudget::default()).require_a_known_name(&meta.connection);
    read(MysqlSnapshotKind::Operational).unwrap();
    let reason = read(MysqlSnapshotKind::StatementCounters).unwrap_err().message;
    assert!(reason.contains("doesn't turn into lower case everywhere"), "{reason}");
}

/// The catalog has the table `Stock` in the database `Shop`, and the list of its counters has `stock` in `shop`. In the
/// history both have to be one table.
mod folded {
    use super::*;
    use crate::{names::Spelling, reads::session::error_of_warning};
    use culprit_model::{Error, StateSourceCoverage, error_detail::CollectionStop};
    use culprit_protocol::{SnapshotScope, list_parts::Took};

    const TOOK: Took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(1) };

    /// The two reads with such a list, and what their statement about it has.
    const LISTS: [(MysqlSnapshotKind, &str, &str); 2] = [
        (
            MysqlSnapshotKind::Operational,
            "table_io_waits_summary_by_table",
            "performance_schema.table_io_waits_summary_by_table",
        ),
        (MysqlSnapshotKind::Catalog(Kind::Statistics), "COLUMN_STATISTICS", "column-histogram-metadata"),
    ];

    /// What a read keeps of these tables of a list: the saved rows, and what its source says.
    fn read(
        (kind, list, source): (MysqlSnapshotKind, &str, &str),
        spelling: Spelling,
        catalog: Result<&[&str]>,
        listed: &[&str],
        budget: &CollectionBudget,
    ) -> (Vec<String>, StateSourceCoverage) {
        let mut meta = native::activity::test_support::metadata();
        let folds = matches!(spelling, Spelling::Folded(_));
        (meta.connection.database_name, meta.connection.spelling) = ("Shop".into(), spelling);
        (meta.connection.flavor, meta.connection.version) = (Flavor::Mysql, "8.4.0".into());
        let mut read = PagedRead::new(kind, budget);
        read.metadata = Some(meta);
        read.begin().unwrap();
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        let mut names = (folds, catalog);
        let mut saved = vec![];
        loop {
            let statement = read.next_statement().unwrap().unwrap();
            let mut answer = Ok(());
            if statement.sql.contains(crate::catalog::TABLE_NAMES) {
                assert!(std::mem::take(&mut names.0), "the names are asked for once, and only there");
                assert_eq!(statement.parameters, [Value::from("Shop")]);
                assert_eq!(statement.row_limit, budget.max_snapshot_rows as usize + 1);
                match &names.1 {
                    Ok(tables) => {
                        for table in tables.iter().take(statement.row_limit) {
                            let row = Rec::from_values(vec![("name", (*table).into())]);
                            assert!(read.decode(vec![row], false, grammar).unwrap().is_empty());
                        }
                    }
                    Err(error) => answer = Err(error.clone()),
                }
            } else if statement.sql.contains(list) {
                assert!(!names.0, "the names come before the list");
                assert_eq!(statement.parameters, [Value::from(if folds { "shop" } else { "Shop" })]);
                let row = |table: &&str| {
                    let counted =
                        ["fetches", "inserts", "updates", "deletes", "buckets"].map(|name| (name, 1u64.into()));
                    let names = ["name", "table_name"].map(|name| (name, (*table).into()));
                    let rest =
                        [("schema_name", "shop".into()), ("column_name", "id".into()), ("kind", "singleton".into())];
                    Rec::from_values(counted.into_iter().chain(names).chain(rest).collect()).selected_by(&statement.sql)
                };
                let records = read.decode(listed.iter().map(row).collect(), true, grammar).unwrap();
                saved = records.iter().map(|record| table_of(&record.record)).collect();
            }
            if read.finish_stream(answer, TOOK).unwrap() {
                break;
            }
        }
        let scope =
            read.completed_scopes().unwrap().into_iter().find(|scope| scope.source().eq_ignore_ascii_case(source));
        let Some(SnapshotScope::Available { part, .. }) = scope else { panic!("{source} has an answer") };
        let coverage = StateSourceCoverage::observed(source.into(), saved.len() as u32, true).with_part(part);
        assert!(coverage.is_valid(), "{coverage:?}");
        (saved, coverage)
    }

    fn table_of(row: &MysqlSnapshotRow) -> String {
        match row {
            MysqlSnapshotRow::Operational(row) => row.identity.id.clone(),
            MysqlSnapshotRow::Catalog(_, row) => row.catalog().properties["table_name"].clone(),
            _ => panic!("another row"),
        }
    }

    fn said(coverage: &StateSourceCoverage) -> String {
        coverage.missing_rows_message().map(|said| said.render()).unwrap_or_default()
    }

    #[test]
    fn counters_belong_to_the_table_of_the_catalog_and_are_left_out_with_a_reason_if_nobody_can_tell_which_one() {
        let all = CollectionBudget::default();
        let folded = || Spelling::Folded("shop".into());
        for list in LISTS {
            let (tables, coverage) = read(list, folded(), Ok(&["Stock", "orders"]), &["stock", "orders"], &all);
            assert_eq!(
                (tables.as_slice(), said(&coverage).as_str()),
                (["Stock", "orders"].map(String::from).as_slice(), "")
            );
            assert!(coverage.complete_scope);

            // `lines` can be either of the two, and somebody has dropped `gone` meanwhile.
            let catalog = ["Lines", "Stock", "lines"];
            let (tables, coverage) = read(list, folded(), Ok(&catalog), &["gone", "lines", "stock"], &all);
            assert_eq!(tables, ["Stock"]);
            let words = said(&coverage);
            assert!(!coverage.complete_scope && words.contains("the tables gone and lines"), "{words}");
            assert!(words.contains("none fits, or more than one does"), "{words}");

            // Here `stock` is another table, and nobody asks the catalog.
            let (tables, coverage) = read(list, Spelling::Stored, Ok(&[]), &["stock", "gone"], &all);
            assert_eq!((tables, said(&coverage)), (vec!["stock".into(), "gone".into()], String::new()));
        }
    }

    #[test]
    fn counters_come_without_the_names_of_the_catalog_and_say_which_tables_they_lack() {
        let folded = || Spelling::Folded("shop".into());
        for list in LISTS {
            // Two names are read, and there is a third one. What is among the first two still has its counters.
            let two = CollectionBudget { max_snapshot_rows: 2, ..CollectionBudget::default() };
            let (tables, coverage) = read(list, folded(), Ok(&["Items", "Orders", "Stock"]), &["stock", "items"], &two);
            assert_eq!(tables, ["Items"]);
            let words = said(&coverage);
            assert!(
                words.contains("the table stock") && words.contains("more tables than Culprit reads the names of"),
                "{words}"
            );
            let (tables, coverage) = read(list, folded(), Ok(&["Items", "Stock"]), &["stock", "items"], &two);
            assert_eq!((tables.len(), said(&coverage)), (2, String::new()), "two are no more than two");

            let refused = Error::new(ErrorCode::PermissionDenied, "SELECT command denied");
            for (error, why) in
                [(refused, None), (error_of_warning(3024).unwrap(), Some(CollectionStop::TimedOut.message()))]
            {
                let (tables, coverage) = read(list, folded(), Err(error), &["stock", "items"], &two);
                assert!(tables.is_empty(), "{tables:?}");
                let words = said(&coverage);
                assert!(words.contains("the tables items and stock"), "{words}");
                assert!(words.contains("doesn't have the names of all tables"), "{words}");
                assert!(why.is_none_or(|why| words.ends_with(&why.render())), "{words}");
            }
        }
    }

    /// More tables than the list keeps are cut first, so none of them counts as one that nobody could tell.
    #[test]
    fn a_table_behind_the_limit_of_the_counters_is_not_one_that_nobody_could_tell() {
        let two = CollectionBudget { max_snapshot_rows: 2, ..CollectionBudget::default() };
        let folded = Spelling::Folded("shop".into());
        let (tables, coverage) = read(LISTS[0], folded, Ok(&["Items"]), &["items", "stock", "orders"], &two);
        assert_eq!(
            (tables.as_slice(), coverage.stopped),
            (["Items".into()].as_slice(), Some(CollectionStop::RowLimit))
        );
        let words = said(&coverage);
        assert!(words.contains("the table stock") && !words.contains("orders"), "{words}");

        // The list is cut all the same if every table that it keeps is known.
        let folded = Spelling::Folded("shop".into());
        let (tables, coverage) = read(LISTS[0], folded, Ok(&["Items", "Stock"]), &["items", "stock", "orders"], &two);
        assert_eq!(tables, ["Items", "Stock"]);
        assert_eq!((coverage.stopped, coverage.complete_scope), (Some(CollectionStop::RowLimit), false));
    }

    /// Without an answer to say so, the session is gone.
    #[test]
    fn a_lost_connection_ends_the_read_also_while_the_names_come() {
        let mut meta = native::activity::test_support::metadata();
        (meta.connection.database_name, meta.connection.spelling) = ("Shop".into(), Spelling::Folded("shop".into()));
        (meta.connection.flavor, meta.connection.version) = (Flavor::Mysql, "8.4.0".into());
        let mut read = PagedRead::new(LISTS[0].0, &CollectionBudget::default());
        read.metadata = Some(meta);
        read.begin().unwrap();
        while !read.next_statement().unwrap().unwrap().sql.contains(crate::catalog::TABLE_NAMES) {
            assert!(!read.finish_stream(Ok(()), TOOK).unwrap());
        }
        let lost = CollectionStop::SourceUnavailable.error();
        assert!(read.finish_stream(Err(lost), TOOK).is_err());
    }
}
