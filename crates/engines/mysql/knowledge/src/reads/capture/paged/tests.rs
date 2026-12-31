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
