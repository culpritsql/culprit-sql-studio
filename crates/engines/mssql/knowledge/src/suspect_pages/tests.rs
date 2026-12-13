use culprit_model::{DatabaseIdentity, EngineId, SourceContinuity};
use culprit_protocol::{CollectionDescriptionFields, CollectionTarget};

use super::*;
use crate::authority::fixture::{local, point};

const LOCAL: SqlServerVersion = SqlServerVersion { edition: 3, major: 16 };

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
                    last_reported_time_without_offset: None,
                },
                point(2),
            )
            .unwrap(),
        ],
        read_complete: true,
    }
}

#[test]
fn version_admission_suspect_pages_scans_require_an_instance_and_selection_remains_narrower() {
    for (edition, major, scan, selected) in [
        (1, 16, false, false),
        (2, 15, true, false),
        (2, 16, true, true),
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
    let azure = SqlServerVersion { edition: 5, major: 16 };
    let mi = SqlServerVersion { edition: 8, major: 16 };
    let old = SqlServerVersion { major: 15, ..LOCAL };
    assert!(READ.available_on(LOCAL, ReadRoute::Scan));
    assert!(READ.available_on(mi, ReadRoute::Scan));
    assert!(READ.available_on(old, ReadRoute::Scan));
    assert!(READ.available_on(LOCAL, ReadRoute::Selected));
    assert!(!READ.available_on(mi, ReadRoute::Selected));
    assert!(!READ.available_on(old, ReadRoute::Selected));
    assert!(!READ.available_on(azure, ReadRoute::Scan));
    assert!(!READ.available_on(azure, ReadRoute::Selected));
    assert_eq!(READ.recipe.budget.max_snapshot_rows, 1);
    assert_eq!(READ.recipe.budget.max_queries, 12);
    assert!(READ.recipe.budget.validate().is_ok());
    assert!(matches!(READ.recipe.selection(), culprit_protocol::SelectionFields::Snapshot { target: None, .. }));
    let query = READ.query;
    let aggregate = query.find("COUNT_BIG(CASE WHEN event_type IN(1,2,3) THEN 1 END)").unwrap();
    let retained = query.find("COUNT_BIG(*) AS retained_rows").unwrap();
    let native_clock = query.find("MAX(CASE WHEN event_type IN(1,2,3) THEN last_update_date END)").unwrap();
    assert!(aggregate < retained && retained < native_clock);
    assert_eq!(query.matches("FROM msdb.dbo.suspect_pages").count(), 1);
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

    let shared = (READ.share)(section);
    assert_eq!(shared.source_state, SourceState::Unavailable);
    assert!(shared.active_rows.is_none());
    assert!(shared.observed_at.is_none());
    assert!(shared.unavailable_reason.is_some());
    assert_eq!(read.rows[0].row.active_rows, Counter::new(0));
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

#[test]
fn the_selected_capture_is_reserved_by_owner_source_recipe_and_stream() {
    let mut key = culprit_protocol::MeaningKey {
        owner: ID,
        source: culprit_model::SourceId::parse(CAPTURE_SOURCE).unwrap(),
        stream: READ.recipe.stream,
        dataset: READ.recipe.id.into(),
    };
    assert!(READ.owns_retained_read(&key).unwrap());
    key.owner = EngineId::from_static("other-owner");
    assert!(READ.owns_retained_read(&key).is_err());
    key.owner = ID;
    key.stream = TelemetryStream::ResourceSamples;
    assert!(READ.owns_retained_read(&key).is_err());
    key.stream = READ.recipe.stream;
    key.dataset = "another-read".into();
    assert!(READ.owns_retained_read(&key).is_err());
    key.source = culprit_model::SourceId::parse("another-source").unwrap();
    assert!(!READ.owns_retained_read(&key).unwrap());
    key.dataset = READ.recipe.id.into();
    assert!(READ.owns_retained_read(&key).is_err());
}
