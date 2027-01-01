use culprit_model::catalog::NativeCatalogDefinition;
use culprit_model::workload::LoggedFailure;
use culprit_model::{
    Counter, DatabaseIdentity, EngineId, ErrorCode, Severity, SourceContinuity, StateSourceCoverage, UtcInstant,
};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionDescriptionFields, CollectionStop, CollectionSubject, CollectionTarget,
    DatasetFields, ObservationFrame, Sample, SourcePartition,
    saved_catalog::{CatalogRead, CatalogUse, SavedCatalog, SavedCatalogRow},
};

use crate::{
    ID,
    catalog::{
        self,
        sequences::Sequences,
        tables::{TableRow, Tables},
    },
    checks,
    evidence::SqliteFact,
    file::{self, FileHealth, FilePragma, JournalMode, PragmaValue},
    reads::{self, DeclaredRead, FileDataset, FileScope, Read, SqliteDataset},
    session::Answers,
};

mod reports;

const AT: &str = "2026-03-01T10:00:00Z";

#[test]
fn publication_respects_each_dataset_ceiling_and_never_raises_the_native_budget() {
    let caller = CollectionBudget::upper_limits();
    for read in reads::READS {
        let publication = read.publication_budget(&caller).unwrap();
        assert!(publication.fits_within(&caller));
        assert_eq!(publication.max_snapshot_rows, read.max_rows);
        assert!(publication.page_rows <= read.max_rows);
    }
    let invalid = CollectionBudget { total_timeout_ms: 0, ..caller };
    assert!(Tables::READ.publication_budget(&invalid).is_err());
}

#[test]
fn a_read_with_more_rows_than_it_may_give_has_none_instead_of_the_first_ones() {
    let sequences = |rows: u32| {
        let there = vec![vec![Some("1".into())]];
        let rows = (0..rows).map(|number| vec![Some(format!("table {number}")), Some("7".into())]).collect();
        FileDataset::Sequences.scanned(&mut Answers(vec![there, rows])).map(|rows| rows.map(|rows| rows.len()))
    };
    let most = Sequences::READ.max_rows;
    assert_eq!(sequences(most).unwrap(), Some(most as usize));
    assert_eq!(sequences(most + 1).unwrap_err().message, CollectionStop::RowLimit.error().message);
}

/// A shared report hides the name of every other source.
#[test]
fn each_read_has_its_source_among_the_names_of_the_engine() {
    let names: Vec<_> = reads::SCAN_SOURCES.names().collect();
    for read in reads::READS {
        assert!(names.contains(&read.source), "{} reads {}, and nobody declares that name", read.id, read.source);
    }
}

#[test]
fn scan_and_retained_inventories_preserve_provider_names_and_refusals() {
    let names: Vec<_> = reads::SOURCES.iter().map(|source| source.name).collect();
    let of_the_scan = ["catalog", "statistics", "sizes", "settings", "query log", "wal_file", "foreign-key-check"];
    let checked: Vec<_> = reads::READS.iter().filter_map(|read| Some(read.checked?.source().name)).collect();
    assert_eq!(names, [&of_the_scan[..], &checked].concat());
    /// A host has the datasets of other engines too.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum HostDataset {
        Sqlite(SqliteDataset),
        AnotherEngine,
    }
    impl From<SqliteDataset> for HostDataset {
        fn from(own: SqliteDataset) -> Self {
            Self::Sqlite(own)
        }
    }
    type Selection = culprit_protocol::collection_selection::CollectionSelection<HostDataset, (), FileScope, (), ()>;
    let subject = CollectionSubject::Database;
    for read in reads::READS {
        assert_eq!(read.dataset.read().id, read.id);
        let selection = Selection::plain_snapshot(read.dataset.recorded());
        assert_eq!(Read::select(&subject, &selection).unwrap().id, read.id);
    }
    for unsupported in [
        Selection::plain_snapshot(DatasetFields::StatementCounters),
        Selection::plain_snapshot(DatasetFields::Replication),
        Selection::plain_snapshot(DatasetFields::Jobs),
        Selection::plain_snapshot(DatasetFields::Native(HostDataset::AnotherEngine)),
        Selection::source_snapshot(DatasetFields::Settings, reads::FILE_SOURCE),
        Selection::ResourceHistory { from: AT.into(), until: "2026-03-01T10:00:01Z".into() },
    ] {
        let error = Read::select(&subject, &unsupported).err().expect("unregistered file request");
        assert_eq!(error.code, ErrorCode::Unsupported);
    }
}

#[test]
fn file_pragmas_are_allowlisted_and_counter_zero_is_not_absence() {
    assert_eq!(FilePragma::FreelistCount.parse("0").unwrap(), PragmaValue::Count(Counter::new(0)));
    assert_eq!(FilePragma::JournalMode.parse("wal").unwrap(), PragmaValue::JournalMode(JournalMode::Wal));
    for (pragma, value) in [
        (FilePragma::AutoVacuum, "3"),
        (FilePragma::PageSize, "1000"),
        (FilePragma::PageCount, "-1"),
        (FilePragma::Encoding, "arbitrary"),
        (FilePragma::JournalMode, "invalid"),
    ] {
        assert!(pragma.parse(value).is_err());
    }
    let mut health = FileHealth {
        journal_mode: JournalMode::Wal,
        page_size: Counter::new(4096),
        pages: Counter::new(3),
        free_pages: Counter::new(0),
        wal_bytes: Some(Counter::new(0)),
    };
    assert!(health.is_valid());
    health.journal_mode = JournalMode::Delete;
    assert!(!health.is_valid(), "only a WAL observation can establish a WAL length");
    health.wal_bytes = None;
    assert_eq!(health.bytes().unwrap().get(), 12_288);
    assert_eq!(file::full_file_budget_ms(true, Some(Counter::new(128 << 20)), JournalMode::Delete).unwrap(), 500);
    assert!(file::full_file_budget_ms(true, Some(Counter::new((128 << 20) + 1)), JournalMode::Delete).is_err());
    assert_eq!(file::full_file_budget_ms(true, Some(Counter::new(1 << 30)), JournalMode::Wal).unwrap(), 3_000);
    assert!(file::full_file_budget_ms(false, None, JournalMode::Wal).is_err());
}

#[test]
fn sqlite_stat1_preserves_large_values_and_rejects_bad_native_rows() {
    let decoded = catalog::Stat1Row::decode(
        "orders".into(),
        Some("by_customer".into()),
        "18446744073709551615 12 1 unordered noskipscan sz=30",
    )
    .unwrap();
    assert_eq!(decoded.estimates.iter().map(|counter| counter.get()).collect::<Vec<_>>(), [u64::MAX, 12, 1]);
    for invalid in ["", "12 -1", "12 18446744073709551616", "12 unrecognized", "12 unordered 4", "12 sz=no"] {
        assert!(catalog::Stat1Row::decode("orders".into(), None, invalid).is_err(), "{invalid}");
    }
}

#[test]
fn a_declared_read_keeps_its_sources_and_needs_its_partition_incarnation_and_coverage() {
    assert!(reads::has_source(file::operational::Operational::READ.source));
    assert!(!reads::has_source("another-source"));

    let database = DatabaseIdentity::file(ID, "orders", "/fixture/orders.db".into());
    let check = |database: DatabaseIdentity, partition, coverage: &[&str]| {
        Tables::READ.validate_scope(&database.into(), &partition, reads::SCHEMA_SOURCE, coverage)
    };
    let coverage = [reads::SCHEMA_SOURCE];
    assert!(check(database.clone(), SourcePartition::Target, &coverage).is_err());
    let database = DatabaseIdentity { incarnation: Some("generation-1".into()), ..database };
    assert!(check(database.clone(), SourcePartition::Target, &coverage).is_ok());
    let wrong = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert!(check(database.clone(), wrong, &coverage).is_err());
    assert!(check(database, SourcePartition::Target, &[reads::FILE_SOURCE]).is_err());
}

/// One capture of a file's catalog.
fn capture<'a>(
    target: &'a CollectionTarget,
    dataset: FileDataset,
    sources: &'a [StateSourceCoverage],
    rows: Vec<Option<SavedCatalogRow<'a, SqliteFact>>>,
) -> CatalogRead<'a, SqliteFact> {
    CatalogRead {
        target,
        used: CatalogUse::Judged,
        dataset: dataset.recorded(),
        observed_until: "2026-03-01T10:00:01Z",
        sources,
        rows,
        complete: true,
    }
}

#[test]
fn catalog_sections_distinguish_empty_missing_and_unavailable_file_observations() {
    use culprit_model::SectionStatus;

    let mut database = DatabaseIdentity::file(ID, "orders", "/fixture/orders.db".into());
    let unnamed = CollectionTarget::from(database.clone());
    database.incarnation = Some("generation-1".into());
    let target = CollectionTarget::from(database.clone());
    let section = |target, coverage: StateSourceCoverage| {
        SqliteFact::section(&capture(target, FileDataset::Objects, &[coverage], Vec::new()))
    };
    let source = reads::SCHEMA_SOURCE;
    let empty = StateSourceCoverage::observed(source.into(), 0, true);
    let unread = StateSourceCoverage::observed(source.into(), 1, true);
    let unavailable = StateSourceCoverage::unavailable(source.into(), ErrorCode::PermissionDenied, None);
    let absent = StateSourceCoverage::not_applicable(source.into());
    for (coverage, status, count) in [
        (empty.clone(), SectionStatus::Empty, Some(0)),
        (unread, SectionStatus::Partial, Some(0)),
        (unavailable, SectionStatus::Unavailable, None),
        (absent, SectionStatus::NotApplicable, None),
    ] {
        let section = section(&target, coverage).unwrap().unwrap();
        assert_eq!(section.header.status, status);
        assert_eq!(section.header.observed_rows, count);
        assert_eq!(section.header.provenance.database.as_ref(), Some(&database));
        assert_eq!(section.header.provenance.taken_at.as_str(), "2026-03-01T10:00:01Z");
        assert_eq!(section.header.id, "file-catalog-objects");
    }

    let another_source = StateSourceCoverage::observed(reads::STAT_SOURCE.into(), 0, true);
    assert!(section(&target, another_source).unwrap().is_none());
    assert!(section(&unnamed, empty).is_err(), "nothing says which file it was");
}

/// The title of an entry is a name in the file. It stays when a copy is shared, a value that stands in it does not.
#[test]
fn a_shared_catalog_section_keeps_the_names_of_the_file() {
    let mut database = DatabaseIdentity::file(ID, "orders", "/fixture/orders.db".into());
    database.incarnation = Some("generation-1".into());
    let target = CollectionTarget::from(database);
    let title = |name: &str| {
        let definition = NativeCatalogDefinition {
            identity: culprit_model::NativeIdentity::new(name).qualified("schema", "main"),
            object_type: "table".into(),
            properties: [("name".into(), name.into()), ("table_name".into(), name.into())].into(),
            definition: None,
            predicate: None,
            digests: Default::default(),
        };
        let coverage = [StateSourceCoverage::observed(reads::SCHEMA_SOURCE.into(), 1, true)];
        let rows = vec![Some(SavedCatalogRow::Definition(&definition))];
        let section = SqliteFact::section(&capture(&target, FileDataset::Objects, &coverage, rows)).unwrap().unwrap();
        let title = &section.body.entries[0].title;
        let shared = title.source().unwrap().shared(culprit_sqlite_portable::PROFILE.grammar).unwrap().render();
        (title.text().to_owned(), shared)
    };
    assert_eq!(title("order_items"), ("order_items".into(), "order_items".into()));
    let (own, shared) = title("of 'lost'");
    assert!(own.contains("lost") && !shared.contains("lost"), "{shared}");
}

#[test]
fn captured_catalog_is_bound_to_the_file_and_its_declared_source() {
    let database = DatabaseIdentity::file(ID, "orders", "/fixture/orders.db".into());
    let at = UtcInstant::parse(AT).unwrap();
    let read = CapturedRead::<Tables> {
        description: CollectionDescriptionFields {
            target: database.clone().into(),
            partition: SourcePartition::Target,
            source: Tables::READ.source_id().unwrap(),
            observation: ObservationFrame::Snapshot {
                observed_from: at.clone(),
                observed_until: at.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(reads::SCHEMA_SOURCE.into(), 1)],
            },
            continuity: SourceContinuity::Unverified,
            scope: FileScope { database },
        },
        rows: vec![Sample {
            source: Tables::READ.source_id().unwrap(),
            observed_at: at,
            key: "orders".into(),
            row: TableRow {
                object: catalog::SchemaRow {
                    kind: catalog::ObjectKind::Table,
                    name: "orders".into(),
                    table: "orders".into(),
                    root_page: Some(Counter::new(5)),
                    without_rowid: Some(false),
                    virtual_table: false,
                    definition: Some("CREATE TABLE orders (id INTEGER)".into()),
                },
                has_primary_key: Some(false),
            },
        }],
        read_complete: true,
    };
    let budget = CollectionBudget::default();
    assert!(Tables::validate(&read, &budget).is_ok());
    let mut wrong = read.clone();
    wrong.description.scope.database.engine = EngineId::from_static("another-owner");
    assert!(Tables::validate(&wrong, &budget).is_err());
    let mut wrong = read.clone();
    wrong.rows[0].row.object.kind = catalog::ObjectKind::View;
    assert!(Tables::validate(&wrong, &budget).is_err());
}

#[test]
fn file_checks_grade_large_supported_measurements_and_dated_failures() {
    let at = UtcInstant::parse(AT).unwrap();
    assert!(checks::decide_wal(Some(0.0), &at, None).is_none());
    assert!(checks::decide_wal(None, &at, None).is_none());
    let earlier =
        culprit_model::measurement::CounterReading { at: "2026-02-28T10:00:00Z".into(), count: 0.0, reference: None };
    let wal = checks::decide_wal(Some((16 << 20) as f64), &at, Some(&earlier)).unwrap();
    assert!(checks::wal_words(&wal).fix.unwrap().sql.is_none());
    let future = culprit_model::measurement::CounterReading { at: "2027-01-01T10:00:00Z".into(), ..earlier };
    assert!(checks::decide_wal(Some((16 << 20) as f64), &at, Some(&future)).is_none());
    let input = checks::ConfigInput {
        has_statistics: false,
        tables: &[],
        indexes: &[],
        pages: Some(16_384.0),
        free_pages: Some(4_096.0),
        page_size: Some(4_096.0),
        auto_vacuum: Some(2),
        broken_foreign_keys: &[],
    };
    let cases = checks::decide_config(&input);
    assert_eq!(cases.len(), 1);
    let words = checks::config_words(&cases[0]);
    let profile = &culprit_sqlite_portable::PROFILE;
    let sql = words.fix.unwrap().sql.unwrap();
    for disclosure in [culprit_model::AdviceDisclosure::Granted, culprit_model::AdviceDisclosure::Redacted] {
        assert_eq!(
            culprit_model::present_suggested(&sql, disclosure, profile.dialect(), profile.grammar()).unwrap(),
            "PRAGMA incremental_vacuum;"
        );
    }
    let failure = LoggedFailure {
        query_id: "q".into(),
        code: "SQLITE_CORRUPT".into(),
        statement: "SELECT ...".into(),
        count: 1.0,
        first_at: None,
        last_at: Some(at.clone()),
    };
    let now = culprit_model::format::epoch_seconds(at.as_str());
    let case = checks::assess_log_failure(&failure, now, 3600.0).unwrap();
    assert_eq!(case.verdict().0, Severity::Medium);
    let unknown = LoggedFailure { last_at: None, ..failure };
    assert_eq!(checks::assess_log_failure(&unknown, now, 3600.0).unwrap().verdict().0, Severity::Low);
}

#[test]
fn invalid_log_counts_and_unrelated_codes_cannot_establish_an_allocation_incident() {
    let now = culprit_model::format::epoch_seconds(AT);
    let mut row = LoggedFailure {
        query_id: "q".into(),
        code: "SQLITE_NOMEM".into(),
        statement: "SELECT value FROM items WHERE id = ?".into(),
        count: 1.0,
        first_at: None,
        last_at: UtcInstant::parse(AT).ok(),
    };
    for count in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        row.count = count;
        assert!(checks::assess_log_failure(&row, now, 3600.0).is_none());
    }
    row.count = 1.0;
    for code in ["SQLITE_FULL", "SQLITE_INTERRUPT", "SIGKILL", "SQLITE_UNKNOWN"] {
        row.code = code.into();
        assert!(checks::assess_log_failure(&row, now, 3600.0).is_some());
    }
}

#[test]
fn live_plan_catalog_binding_canonicalizes_unique_matches_and_leaves_ambiguities_unlinked() {
    use culprit_model::plan::{NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeNames, PortablePlan};
    use culprit_model::{PlanRelationName, SqlIdent};
    use culprit_sqlite_portable::PLAN_POLICY;

    let grammar = PLAN_POLICY.grammar();
    let step = |id: u32, detail: &str, schema: Option<&str>, relation: Option<&str>, index: Option<&str>| PlanNode {
        names: PlanNodeNames {
            relation: relation.map(|rel| PlanRelationName {
                catalog: None,
                schema: schema.map(|s| SqlIdent::new(s).unwrap()),
                relation: SqlIdent::new(rel).unwrap(),
            }),
            index: index.map(|idx| SqlIdent::new(idx).unwrap()),
            ..Default::default()
        },
        facts: Default::default(),
        id,
        op: "Scan".into(),
        kind: NodeKind::Scan,
        detail: Some(detail.into()),
        object: relation.map(str::to_owned),
        index: index.map(str::to_owned),
        seek_predicate: None,
        predicate: None,
        est_rows: 0.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 0.0,
        self_cost: 0.0,
        act_time_ms: None,
        runtime: None,
        warnings: Vec::new(),
        props: Default::default(),
        children: Vec::new(),
    };
    let make_plan = |children: Vec<PlanNode>| PortablePlan {
        facts: PlanFacts::default(),
        view: None,
        engine: ID,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 0.0,
        root: PlanNode { children, ..step(0, "QUERY PLAN", None, None, None) },
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        raw: None,
        insights: None,
    };

    // Case differences and quoted names with embedded dots bind to exact canonical catalog identities.
    let mut plan = make_plan(vec![step(
        1,
        r#"SEARCH "ORDERS.ARCHIVE" USING INDEX "IX_ORDERS.STATUS" (status=?)"#,
        None,
        Some("ORDERS.ARCHIVE"),
        Some("IX_ORDERS.STATUS"),
    )]);
    file::bind_catalog_names(
        &mut plan,
        grammar,
        &[("main", "Orders.Archive")],
        &[("main", "Orders.Archive", "ix_Orders.Status")],
    );
    let node = &plan.root.children[0];
    assert_eq!(
        node.names.relation.as_ref().unwrap(),
        &PlanRelationName {
            catalog: None,
            schema: Some(SqlIdent::new("main").unwrap()),
            relation: SqlIdent::new("Orders.Archive").unwrap(),
        }
    );
    assert_eq!(node.names.index.as_ref().unwrap().as_str(), "ix_Orders.Status");

    // Duplicate schemas (`main` + `aux` / `temp`) keep unqualified references unlinked in either catalog order,
    // while explicit schema qualification binds to the unique schema regardless of order.
    let dual = [("main", "Orders"), ("aux", "orders")];
    let dual_rev = [("aux", "orders"), ("main", "Orders")];
    for catalog_rows in [&dual[..], &dual_rev[..]] {
        let mut unqualified = make_plan(vec![step(1, "SCAN ORDERS", None, Some("ORDERS"), None)]);
        file::bind_catalog_names(&mut unqualified, grammar, catalog_rows, &[]);
        assert_eq!(unqualified.root.children[0].names.relation.as_ref().unwrap().schema, None);

        let mut qualified = make_plan(vec![step(1, "SCAN ORDERS", Some("AUX"), Some("ORDERS"), None)]);
        file::bind_catalog_names(&mut qualified, grammar, catalog_rows, &[]);
        assert_eq!(
            qualified.root.children[0].names.relation.as_ref().unwrap(),
            &PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("aux").unwrap()),
                relation: SqlIdent::new("orders").unwrap(),
            }
        );
    }

    // Missing catalog context and materialized intermediate steps never invent a schema binding.
    let mut missing = make_plan(vec![step(1, "SCAN orders", None, Some("orders"), None)]);
    file::bind_catalog_names(&mut missing, grammar, &[], &[]);
    assert_eq!(missing.root.children[0].names.relation.as_ref().unwrap().schema, None);

    let mut materialized = make_plan(vec![
        step(1, "MATERIALIZE orders", None, None, None),
        step(2, "SCAN orders", None, Some("orders"), None),
    ]);
    file::bind_catalog_names(&mut materialized, grammar, &[("main", "orders")], &[]);
    assert_eq!(materialized.root.children[1].names.relation.as_ref().unwrap().schema, None);
}

#[test]
fn index_statistics_config_decisions_record_canonical_catalog_refs_and_skip_colliding_tables() {
    let mut table = crate::scan::table(
        &catalog::SchemaRow {
            kind: catalog::ObjectKind::Table,
            name: "Orders.Archive".into(),
            table: "Orders.Archive".into(),
            root_page: Some(Counter::new(2)),
            without_rowid: Some(false),
            virtual_table: false,
            definition: None,
        },
        Some(50_000.0),
        None,
        None,
        true,
    );
    let mut index = crate::scan::project_index(
        catalog::IndexRow {
            table: "ORDERS.ARCHIVE".into(),
            name: "ix_Orders_Status".into(),
            unique: false,
            origin: catalog::IndexOrigin::Create,
            partial: false,
            keys: vec![catalog::IndexKey {
                ordinal: 0,
                column: Some("status".into()),
                column_id: 0,
                descending: false,
                collation: None,
            }],
        },
        false,
        None,
        None,
    );
    index.has_statistics = Some(false);

    let single = [table.clone()];
    let indexes = [index];
    let cases = checks::decide_config(&checks::ConfigInput {
        has_statistics: true,
        tables: &single,
        indexes: &indexes,
        pages: None,
        free_pages: None,
        page_size: None,
        auto_vacuum: None,
        broken_foreign_keys: &[],
    });
    assert_eq!(cases.len(), 1);
    match &cases[0] {
        checks::ConfigCase::IndexStatistics { table: owner, missing } => {
            assert_eq!((owner.schema.as_str(), owner.name.as_str()), ("main", "Orders.Archive"));
            assert_eq!(missing.len(), 1);
            assert_eq!(missing[0].name, "ix_Orders_Status");
        }
        _ => panic!("expected IndexStatistics case"),
    }

    // Colliding case-distinct synthetic table entries in the same schema remain unlinked in either row order.
    let mut colliding = table.clone();
    colliding.name = "orders.archive".into();
    table.rows = Some(50_000.0);
    for pair in [[table.clone(), colliding.clone()], [colliding, table]] {
        let cases = checks::decide_config(&checks::ConfigInput {
            has_statistics: true,
            tables: &pair,
            indexes: &indexes,
            pages: None,
            free_pages: None,
            page_size: None,
            auto_vacuum: None,
            broken_foreign_keys: &[],
        });
        assert!(cases.is_empty());
    }
}

#[test]
fn explain_row_decoding_and_session_catalog_enrichment_stay_conservative_under_stops() {
    use crate::session::{NativeRow, Session};
    use culprit_protocol::CollectionStop;
    use culprit_sqlite_portable::plan::plan_from_rows_for_grammar;
    use std::collections::VecDeque;

    let raw = vec![vec![
        Some("2".into()),
        Some("0".into()),
        Some("0".into()),
        Some("SEARCH ORDERS USING INDEX IX_ORDERS_ID (id=?)".into()),
    ]];
    let decoded = file::decode_explain_rows(&raw).unwrap();
    assert_eq!(decoded, vec![(2, 0, "SEARCH ORDERS USING INDEX IX_ORDERS_ID (id=?)".to_owned())]);
    assert!(file::decode_explain_rows(&[vec![Some("1".into()), Some("0".into()), Some("SCAN t".into())]]).is_err());

    struct ScriptedSession {
        replies: VecDeque<culprit_model::Result<Vec<NativeRow>>>,
    }
    impl Session for ScriptedSession {
        fn query(&mut self, _sql: &str, _parameters: &[&str]) -> culprit_model::Result<Vec<NativeRow>> {
            self.replies.pop_front().expect("scripted session reply")
        }
    }

    let grammar = culprit_sqlite_portable::PROFILE.grammar();
    let mut plan = plan_from_rows_for_grammar("SELECT * FROM ORDERS WHERE id = ?", &decoded, grammar).unwrap();
    let mut session = ScriptedSession {
        replies: VecDeque::from([
            Ok(vec![
                vec![Some("main".into()), Some("Orders".into())],
                vec![Some("main".into()), Some("Invoices".into())],
                vec![Some("unreadable_aux".into()), Some("Other".into())],
            ]),
            Ok(vec![vec![Some("orders".into()), Some("ix_Orders_Id".into())]]),
            Err(culprit_model::Error::new(ErrorCode::QueryFailed, "unreadable attached schema")),
        ]),
    };
    file::enrich_live_plan_catalog(&mut session, &mut plan, grammar);
    let step = &plan.root.children[0];
    let rel = step.names.relation.as_ref().unwrap();
    assert_eq!(rel.schema.as_ref().map(|s| s.as_str()), Some("main"));
    assert_eq!(rel.relation.as_str(), "Orders");
    assert_eq!(step.names.index.as_ref().map(|i| i.as_str()), Some("ix_Orders_Id"));

    // Budget exhaustion (`CollectionStopped`) aborts partial enrichment instead of binding against truncated schemas.
    let mut stopped_plan = plan_from_rows_for_grammar("SELECT * FROM ORDERS WHERE id = ?", &decoded, grammar).unwrap();
    let mut stopped_session = ScriptedSession {
        replies: VecDeque::from([
            Ok(vec![vec![Some("main".into()), Some("Orders".into())], vec![Some("aux".into()), Some("Orders".into())]]),
            Ok(vec![vec![Some("orders".into()), Some("ix_Orders_Id".into())]]),
            Err(CollectionStop::QueryLimit.error()),
        ]),
    };
    file::enrich_live_plan_catalog(&mut stopped_session, &mut stopped_plan, grammar);
    assert_eq!(stopped_plan.root.children[0].names.relation.as_ref().unwrap().schema, None);
}
