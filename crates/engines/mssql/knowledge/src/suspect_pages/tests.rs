use culprit_model::{DatabaseIdentity, EngineId, SourceContinuity};
use culprit_protocol::{CollectionDescriptionFields, CollectionTarget, TelemetryStream};

use super::*;
use crate::authority::fixture::{BOXED_2022, local, point};

fn read() -> CapturedRead<SuspectPages> {
    CapturedRead::<SuspectPages> {
        description: CollectionDescriptionFields {
            source: READ.source_id(),
            target: CollectionTarget::Database(DatabaseIdentity::server(ID, "shop", "example.invalid", 1433, None)),
            partition: SourcePartition::Target,
            continuity: SourceContinuity::Unverified,
            scope: SuspectPagesScope::Scan { database_writable: None },
            observation: ObservationFrame::Snapshot {
                observed_from: point(0),
                observed_until: point(5),
                records: 1,
                sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
            },
        },
        rows: vec![
            sample(
                SuspectPageRow {
                    database: "shop".into(),
                    native_database_id: 7,
                    database_writable: None,
                    active_rows: Counter::new(0),
                    retained_rows: Counter::new(8),
                    table_is_full: false,
                    page_verify: None,
                    last_good_checkdb_without_offset: None,
                    before_database: None,
                    last_reported_time_without_offset: None,
                    pages: Vec::new(),
                },
                point(2),
            )
            .unwrap(),
        ],
        read_complete: true,
    }
}

#[test]
fn a_scan_and_a_schedule_read_every_release_of_a_server_of_ones_own() {
    for (edition, major, scan, selected) in [
        (1, 16, false, false),
        (2, 10, false, false),
        (2, 14, true, true),
        (2, 15, true, true),
        (2, 16, true, true),
        (2, 17, true, true),
        (2, 99, true, true),
        (3, 16, true, true),
        (4, 16, true, true),
        (5, 12, false, false),
        (6, 16, false, false),
        (8, 16, true, false),
        (11, 16, false, false),
        (73, 16, false, false),
    ] {
        let version = SqlServerVersion::from_native(edition, major).unwrap();
        assert_eq!(READ.available_on(version, ReadRoute::Scan), scan, "{edition}/{major}");
        assert_eq!(READ.available_on(version, ReadRoute::OptInScan), scan, "{edition}/{major}");
        assert_eq!(READ.available_on(version, ReadRoute::Selected), selected, "{edition}/{major}");
    }
}

#[test]
fn routes_use_the_original_scan_and_selected_availability() {
    let azure = SqlServerVersion::from_native(5, 16).unwrap();
    let mi = SqlServerVersion::from_native(8, 16).unwrap();
    let old = SqlServerVersion::from_native(3, 14).unwrap();
    assert!(READ.available_on(BOXED_2022, ReadRoute::Scan));
    assert!(READ.available_on(mi, ReadRoute::Scan));
    assert!(READ.available_on(old, ReadRoute::Scan));
    assert!(READ.available_on(BOXED_2022, ReadRoute::Selected));
    assert!(!READ.available_on(mi, ReadRoute::Selected));
    assert!(READ.available_on(old, ReadRoute::Selected));
    assert!(!READ.available_on(azure, ReadRoute::Scan));
    assert!(!READ.available_on(azure, ReadRoute::Selected));
    assert_eq!(BUDGET.max_snapshot_rows, 1);
    assert_eq!(BUDGET.max_queries, 12);
    assert!(BUDGET.validate().is_ok());
    let selects = <SuspectPages as crate::reads::OwnRead>::SELECTS;
    assert!(
        matches!(selects, Selects::Dataset(DatasetFields::Native(MssqlDataset::SuspectPages))),
        "it takes no target"
    );
    let query = READ.query;
    let aggregate = query.find("COUNT_BIG(CASE WHEN event_type IN(1,2,3) THEN 1 END)").unwrap();
    let retained = query.find("COUNT_BIG(*) AS retained_rows").unwrap();
    let native_clock = query.find("MAX(CASE WHEN event_type IN(1,2,3) THEN last_update_date END)").unwrap();
    assert!(aggregate < retained && retained < native_clock);
    assert_eq!(query.matches("FROM msdb.dbo.suspect_pages").count(), 3);
}

#[test]
fn measured_zero_and_unknown_native_clock_survive_the_settled_projection() {
    let read = read();
    let coverage = Coverage::default();
    let section = (READ.meaning)(Some(&read), &coverage).unwrap().unwrap();
    assert_eq!(section.active_rows, Some(Counter::new(0)));
    assert_eq!(section.retained_rows, Some(Counter::new(8)));
    assert!(section.last_reported_time_without_offset.is_none());
    assert_eq!(section.source_state, SourceState::Collected);
    assert!((READ.meaning)(None, &coverage).unwrap().is_none());
}

#[test]
fn denied_unsupported_and_partial_have_distinct_meaning_from_empty() {
    for code in [ErrorCode::PermissionDenied, ErrorCode::Unsupported] {
        let mut read = read();
        read.rows.clear();
        let ObservationFrame::Snapshot { records, sources, .. } = &mut read.description.observation else {
            unreachable!()
        };
        *records = 0;
        *sources = vec![StateSourceCoverage::unavailable(SOURCE.into(), code, None)];
        let section = (READ.meaning)(Some(&read), &Coverage::default()).unwrap().unwrap();
        assert_eq!(section.source_state, SourceState::Unavailable);
        assert!(section.active_rows.is_none());
        let expected = match code {
            ErrorCode::PermissionDenied => culprit_model::t!("view.suspect_pages.permission"),
            _ => culprit_model::t!("view.suspect_pages.unsupported"),
        };
        assert_eq!(section.unavailable_reason.unwrap().text(), expected);
        assert_eq!(section.limitations.len(), 6);
    }

    let mut read = read();
    read.read_complete = false;
    read.rows.clear();
    let section = (READ.meaning)(Some(&read), &Coverage::default()).unwrap().unwrap();
    assert_eq!(section.source_state, SourceState::Partial);
    assert_eq!(section.read_complete, Some(false));
    assert!(section.active_rows.is_none());
    assert_eq!(section.limitations.len(), 7);

    let mut coverage = Coverage::default();
    coverage.not_applicable(&READ.source, message!("provider.mssql.suspect_pages.not_applicable"));
    let section = (READ.meaning)(None, &coverage).unwrap().unwrap();
    assert_eq!(section.source_state, SourceState::NotApplicable);
    assert!(section.active_rows.is_none());
}

#[test]
fn selected_capture_requires_the_writable_primary_and_the_current_numeric_database_id() {
    let mut read = read();
    let (context, authority) = local();
    let mut partition = context.partition;
    let SourcePartition::InstanceLocal { epoch, .. } = &mut partition else { unreachable!() };
    *epoch = Some(culprit_model::plan::digest(&serde_json::to_vec(&authority.identity).unwrap()));
    read.description.partition = partition;
    read.description.target = context.target;
    read.description.scope =
        SuspectPagesScope::Selected { native_database: authority.identity, database_writable: true };
    read.rows[0].row.database_writable = Some(true);
    let coverage = Coverage::default();
    assert!((READ.meaning)(Some(&read), &coverage).is_ok());

    let original = read.rows[0].clone();
    let mut row = original.row.clone();
    row.native_database_id = 8;
    read.rows[0] = sample(row, original.observed_at.clone()).unwrap();
    assert!((READ.meaning)(Some(&read), &coverage).is_err());
    read.rows[0] = original;

    let SuspectPagesScope::Selected { database_writable, .. } = &mut read.description.scope else { unreachable!() };
    *database_writable = false;
    assert!((READ.meaning)(Some(&read), &coverage).is_err());
}

#[test]
fn duplicate_rows_foreign_owners_and_out_of_bound_clocks_are_refused() {
    let base = read();
    let mut repeat = base.clone();
    repeat.rows.push(base.rows[0].clone());
    let mut foreign = base.clone();
    let CollectionTarget::Database(database) = &mut foreign.description.target else { unreachable!() };
    database.engine = EngineId::from_static("test-engine");
    let mut late = base.clone();
    late.rows[0].observed_at = point(6);
    for invalid in [repeat, foreign, late] {
        assert!((READ.meaning)(Some(&invalid), &Coverage::default()).is_err());
    }
    assert_eq!(SuspectPageRow::from_batch(208, None).unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(SuspectPageRow::from_batch(229, None).unwrap_err().code, ErrorCode::PermissionDenied);
}

/// The report says how many of the damaged pages were written down before the database had its date, and that date. More
/// pages than there are, or a date that nobody can read, can only be a fault of the read.
#[test]
fn pages_from_before_the_database_are_a_part_of_the_damaged_ones_and_have_a_date() {
    let row = |pages, since: &str| SuspectPageRow {
        active_rows: Counter::new(3),
        last_reported_time_without_offset: Some("2026-10-05T08:00:00.120".into()),
        before_database: Some(PagesBeforeDatabase {
            pages: Counter::new(pages),
            database_since_without_offset: since.into(),
        }),
        ..read().rows.remove(0).row
    };
    let date = "2026-10-05T09:00:00.120";
    for (pages, since, is_valid) in
        [(1, date, true), (3, date, true), (0, date, false), (4, date, false), (3, "yesterday", false)]
    {
        assert_eq!(row(pages, since).is_valid(), is_valid, "{pages} since {since}");
    }
}

#[test]
fn the_selected_capture_is_reserved_by_owner_source_recipe_and_stream() {
    let mut key = culprit_protocol::MeaningKey {
        owner: ID,
        source: culprit_model::SourceId::parse(CAPTURE_SOURCE).unwrap(),
        stream: SuspectPages::CAPTURES.streams[0],
        dataset: SuspectPages::RECIPE.id.name().into(),
    };
    assert!(READ.owns_retained_read(&key).unwrap());
    key.owner = EngineId::from_static("other-owner");
    assert!(READ.owns_retained_read(&key).is_err());
    key.owner = ID;
    key.stream = TelemetryStream::ResourceSamples;
    assert!(READ.owns_retained_read(&key).is_err());
    key.stream = SuspectPages::CAPTURES.streams[0];
    key.dataset = "another-read".into();
    assert!(READ.owns_retained_read(&key).is_err());
    key.source = culprit_model::SourceId::parse("another-source").unwrap();
    assert!(!READ.owns_retained_read(&key).unwrap());
    key.dataset = SuspectPages::RECIPE.id.name().into();
    assert!(READ.owns_retained_read(&key).is_err());
}

#[test]
fn the_capture_of_the_selected_read_becomes_that_read_again() {
    use crate::dataset::MssqlDataset;
    use culprit_protocol::{StateSnapshotDescription, own_rows::test_support::SavedRead};

    let capture = SavedRead {
        target: CollectionTarget::Database(DatabaseIdentity::server(ID, "shop", "example.invalid", 1433, None)),
        partition: SourcePartition::Target,
        source: CAPTURE_SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Native(MssqlDataset::SuspectPages),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let database = culprit_model::NativeIdentity::new("7");
    let described = |read: &SavedRead<MssqlDataset>| {
        selected_description::<MssqlDataset, SuspectPageSample>(read, &read.snapshot, &database, true)
    };
    let description = described(&capture).unwrap();
    assert_eq!(description.source.as_str(), SOURCE);
    let SuspectPagesScope::Selected { native_database, database_writable } = &description.scope else { panic!() };
    assert_eq!((native_database, *database_writable), (&database, true));

    let another = SavedRead { source: SOURCE.into(), ..capture.clone() };
    assert!(described(&another).is_err(), "the capture has a name of its own");
    let mut other_dataset = capture;
    other_dataset.snapshot.dataset = DatasetFields::Jobs;
    assert!(described(&other_dataset).is_err());
}

#[test]
fn the_reserved_capture_name_requires_both_the_dataset_and_its_original_database() {
    use crate::dataset::MssqlDataset;
    use crate::test_support::saved::{Fact, Row, Source};
    use culprit_protocol::own_rows::OwnRows;

    let reserved = <Fact as OwnRows<Source, Row>>::reserves;
    assert!(reserved(CAPTURE_SOURCE));
    assert!(!reserved(SOURCE));
    let (mut context, authority) = local();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { unreachable!() };
    *epoch = Some(culprit_protocol::capture_digest(&authority.identity).unwrap());
    let scope = Fact::SuspectPagesScope { native_database: Box::new(authority.identity), database_writable: true };
    let mut read = Source::new(context, MssqlDataset::SuspectPages, SOURCE, 1);
    read.name = CAPTURE_SOURCE.into();
    let check = <Fact as OwnRows<Source, Row>>::check_read;
    check(&read, Some(&scope)).unwrap();
    assert!(check(&read, None).is_err());
    let mut ordinary = read.clone();
    ordinary.name = "unrelated".into();
    assert!(check(&ordinary, None).is_err());
    ordinary.snapshot.dataset = DatasetFields::Operational;
    check(&ordinary, None).unwrap();
    assert!(check(&ordinary, Some(&scope)).is_err());
    ordinary.name = CAPTURE_SOURCE.into();
    assert!(check(&ordinary, None).is_err());
}

#[test]
fn a_suspect_page_snapshot_can_only_publish_its_own_writable_database_and_source() {
    use crate::dataset::MssqlDataset;
    use crate::test_support::saved::{Fact, Source};
    let (context, authority) = local();
    let mut header = Source::new(context, MssqlDataset::SuspectPages, SOURCE, 1).snapshot;
    let scope = |native_database, database_writable| Fact::SuspectPagesScope {
        native_database: Box::new(native_database),
        database_writable,
    };
    let selected = scope(authority.identity.clone(), true);
    assert!(selected.published_snapshot(&header).unwrap().is_some());
    assert!(scope(authority.identity, false).published_snapshot(&header).is_err());
    assert!(scope(culprit_model::NativeIdentity::new("7"), true).published_snapshot(&header).is_err());
    header.sources[0].source = "different-source".into();
    assert!(selected.published_snapshot(&header).is_err());
}

/// One row too many is refused before anybody looks at the first.
#[test]
fn a_read_keeps_as_many_rows_as_it_declares() {
    let stopped = |rows: u32| {
        let samples = (0..rows).map(|_| Err(CollectionStop::TimedOut.error()));
        CollectionStop::from_error(&READ.retain(read().description, samples, true).err().unwrap())
    };
    assert_eq!(stopped(READ.max_rows), CollectionStop::TimedOut);
    assert_eq!(stopped(READ.max_rows + 1), CollectionStop::InvalidPage);
}

/// The table has room for 1,000 pages of all databases. Whoever doesn't hear that it's full takes silence for health.
#[test]
fn a_full_table_says_that_the_server_records_no_new_page() {
    let mut read = read();
    read.rows[0].row.table_is_full = true;
    let part = read.rows[0].row.part();
    let ObservationFrame::Snapshot { sources, .. } = &mut read.description.observation else { unreachable!() };
    *sources = vec![StateSourceCoverage::collected(SOURCE.into(), 1).with_part(part)];
    let section = (READ.meaning)(Some(&read), &Coverage::default()).unwrap().unwrap();
    assert_eq!(section.source_state, SourceState::Partial);
    let last = section.limitations.last().unwrap().text().to_owned();
    assert_eq!(last, "suspect_pages has only older entries. The server records no new ones now.");
}
