use super::{
    CollectionDescription, CollectionDescriptionFields, READ, SnapshotDataset, SuspectPageSample, SuspectPagesRead,
    SuspectPagesScope, retained_suspect_pages, suspect_page_observation, suspect_page_sample,
};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ExportedRecord, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, NativeIdentity, SharedResourceIdentity, SourceContinuity, StateSourceCoverage};
use culprit_model::{Counter, UtcInstant};
use culprit_model::{SharedResourceKind, coverage::SourceState};
use culprit_mssql::suspect_pages::CAPTURE_SOURCE as SUSPECT_PAGES_CAPTURE;
use culprit_mssql::suspect_pages::{SuspectPageRow, sample, valid_sample};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CapturedReadFields, CollectionTarget, ObservationFrame, SourcePartition};
fn native() -> NativeIdentity {
    NativeIdentity::new("7")
        .qualified("kind", "sql-server-local-database-recovery-epoch")
        .qualified("database_created_without_offset", "2019-01-01T00:00:00.0000000")
        .qualified("database_file_guid", "eeeeeeee-1111-2222-3333-ffffffffffff")
        .qualified("database_guid", "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb")
        .qualified("recovery_fork_guid", "cccccccc-1111-2222-3333-dddddddddddd")
        .qualified("instance_epoch", "private-process")
}
fn fixture_source() -> CollectionDescription {
    let native = native();
    CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "shop",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("private-machine"),
                native: NativeIdentity::new("private-member"),
            }),
            epoch: Some(native.key().unwrap()),
        },
        source: SUSPECT_PAGES_CAPTURE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(crate::source_id::SUSPECT_PAGES.into(), 1)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                native_database: Box::new(native),
                database_writable: true,
            }),
        ),
    }
}
fn point() -> SuspectPageSample {
    sample(
        SuspectPageRow {
            database: "shop".into(),
            native_database_id: 7,
            database_writable: Some(true),
            active_rows: Counter::new(0),
            retained_rows: Counter::new(3),
            last_reported_time_without_offset: None,
        },
        UtcInstant::parse("2020-01-01T00:00:00.5000000Z").unwrap(),
    )
    .unwrap()
}
fn row(point: SuspectPageSample) -> crate::Observation {
    let point = sample(point.row, point.observed_at).unwrap();
    suspect_page_observation(point)
}
#[test]
fn retained_repaired_rows_are_distinct_from_active_errors_and_bind_one_original_id() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = fixture_source();
    let row = row(point());
    assert!(row.is_valid());
    let read = retained_suspect_pages(&source, &[&row], true).unwrap();
    assert_eq!(read.rows[0].row.active_rows.get(), 0);
    assert_eq!(read.rows[0].row.retained_rows.get(), 3);
    assert!(source.partition_is_consistent());
    let record = TelemetryRecord::Operational(row);
    ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "original".into(), revision: None },
        record,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
}
#[test]
fn foreign_ids_roles_source_families_clocks_and_missing_epochs_cannot_acquire_original_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    for change in ["id", "database", "clock", "role", "source", "dataset", "member", "epoch", "vendor"] {
        let mut source = fixture_source();
        let mut value = point();
        match change {
            "id" => value.row.native_database_id = 8,
            "database" => value.row.database = "other".into(),
            "clock" => value.observed_at = UtcInstant::parse("2020-01-01T00:00:02Z").unwrap(),
            "role" => value.row.database_writable = Some(false),
            "member" => {
                source.partition = SourcePartition::InstanceLocal { member: None, epoch: Some(native().key().unwrap()) }
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition {
                    *epoch = Some(digest(b"other-process"))
                }
            }
            "vendor" => {
                let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
                if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition {
                    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
                }
            }
            "dataset" => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope { .. })),
                } = &mut source.observation
                else {
                    unreachable!()
                };
                snapshot.dataset = SnapshotDataset::Operational;
            }
            _ => {}
        }
        let mut row = row(value);
        if change == "source" {
            row.source = crate::source_id::LOG_CAPACITY.into();
        }
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                TelemetryRecord::Operational(row),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}
#[test]
fn null_or_absent_history_is_unknown_and_duplicate_or_impossible_counts_are_rejected() {
    let mut source = fixture_source();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope { .. })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.records = 0;
    snapshot.sources[0] = StateSourceCoverage::unavailable(
        crate::source_id::SUSPECT_PAGES.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let read = retained_suspect_pages(&source, &[], true).unwrap();
    assert!(read.rows.is_empty());
    let source = fixture_source();
    let row = row(point());
    assert!(retained_suspect_pages(&source, &[&row, &row], true).is_err());
    assert!(retained_suspect_pages(&source, &[], true).is_err());
    let partial = retained_suspect_pages(&source, &[], false).unwrap();
    assert!(partial.rows.is_empty());
    assert!(!partial.read_complete);
    for (active, retained) in [(4, 3), (0, i64::MAX as u64 + 1)] {
        let mut point = point();
        point.row.active_rows = Counter::new(active);
        point.row.retained_rows = Counter::new(retained);
        assert!(!valid_sample(&point));
    }
}

#[test]
fn retained_custody_preserves_the_typed_payload_and_original_key() {
    let source = fixture_source();
    let original = row(point());
    let json = serde_json::to_value(&original).unwrap();
    let declared = &json["body"]["data"];
    let sample = &declared["sample"];
    assert_eq!(original.key, digest(br#"["shop","7","2020-01-01T00:00:00.5000000Z"]"#));
    assert_eq!(json["body"]["kind"], "declared-sample");
    assert_eq!(declared["read"], "suspect-pages");
    assert_eq!(sample["source"], crate::source_id::SUSPECT_PAGES);
    assert_eq!(sample["row"]["native_database_id"], 7);
    assert_eq!(sample["row"]["active_rows"], "0");
    assert_eq!(sample["observed_at"], "2020-01-01T00:00:00.5000000Z");
    let stored: crate::Observation = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(serde_json::to_value(&stored).unwrap(), json);
    let read = retained_suspect_pages(&source, &[&stored], true).unwrap();
    assert_eq!(read.rows, [point()]);
    assert_eq!(suspect_page_sample(&stored).unwrap(), &point());
    let mut obsolete = json.clone();
    obsolete["body"] = serde_json::json!({
        "kind": "engine",
        "data": {"engine": "mssql", "fact": {
            "kind": "suspect-page-history",
            "data": {"row": sample["row"], "observed_at": sample["observed_at"]}
        }}
    });
    assert!(serde_json::from_value::<crate::Observation>(obsolete).is_err());
    let mut wrong_key = stored;
    wrong_key.key = digest(b"another-original");
    assert!(retained_suspect_pages(&source, &[&wrong_key], true).is_err());
    let mut wrong_sample_key = json;
    wrong_sample_key["body"]["data"]["sample"]["key"] = serde_json::json!(digest(b"another-original"));
    let wrong_sample_key = serde_json::from_value(wrong_sample_key).unwrap();
    assert!(retained_suspect_pages(&source, &[&wrong_sample_key], true).is_err());
    let mut wrong_source = source;
    wrong_source.source = "another-capture".into();
    assert!(retained_suspect_pages(&wrong_source, &[&original], true).is_err());
}

fn scan_read(target: culprit_model::identity::DatabaseIdentity) -> SuspectPagesRead {
    let mut point = point();
    point.row.database.clone_from(&target.database);
    let point = sample(point.row, point.observed_at).unwrap();
    CapturedReadFields {
        description: CollectionDescriptionFields {
            target: target.clone().into(),
            partition: culprit_protocol::SourcePartition::Target,
            source: READ.source_id(),
            continuity: SourceContinuity::Unverified,
            observation: ObservationFrame::Snapshot {
                observed_from: point.observed_at.clone(),
                observed_until: point.observed_at.clone(),
                records: 1,
                sources: vec![culprit_model::StateSourceCoverage::collected(READ.source.name.into(), 1)],
            },
            scope: SuspectPagesScope::Scan { database_writable: Some(true) },
        },
        rows: vec![point],
        read_complete: true,
    }
}

#[test]
fn sharing_withdraws_the_entire_original_history_and_is_idempotent() {
    let roster = culprit_portable_roster::builtin_roster();
    let baseline: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    for (has_witness, has_sample) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut snapshot = baseline.clone();
        let read = has_witness.then(|| scan_read(snapshot.identity.clone().unwrap()));
        snapshot.mssql_mut().unwrap().suspect_pages = read;
        if has_sample {
            let mut loose_row = point();
            loose_row.row.database = "private-copied-selected-database".into();
            snapshot.observations.push(row(loose_row));
        }
        snapshot.sources.clear();
        let redacted = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
        assert!(redacted.mssql_suspect_pages().is_none());
        let outcome = redacted.sources.iter().find(|source| source.source == crate::source_id::SUSPECT_PAGES);
        if has_witness || has_sample {
            let outcome = outcome.unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(outcome.reason.as_ref().unwrap().message(), culprit_mssql::suspect_pages::sharing_withheld());
        } else {
            assert!(outcome.is_none());
        }
        let json = serde_json::to_value(&redacted).unwrap();
        let retained: crate::Snapshot = serde_json::from_value(json.clone()).unwrap();
        let retained = retained.into_draft().unwrap();
        assert_eq!(
            json,
            serde_json::to_value(
                crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &retained)).unwrap()
            )
            .unwrap()
        );
        assert!(!json.to_string().contains("private-process"));
        assert!(!json.to_string().contains("private-copied-selected-database"));
    }
}

#[test]
fn current_format_preserves_a_native_suspect_pages_witness() {
    let mut draft: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let read = scan_read(draft.identity.clone().unwrap());
    draft.mssql_mut().unwrap().suspect_pages = Some(read.clone());

    let pair = draft.checked_pair().unwrap();
    let flat = serde_json::to_value(&pair).unwrap();
    assert_eq!(flat["format"], crate::SNAPSHOT_FORMAT);
    assert_eq!(flat["native"]["engine"], "mssql");
    assert_eq!(flat["native"]["facts"]["suspect_pages"], serde_json::to_value(&read).unwrap());
    let decoded: crate::Snapshot = serde_json::from_value(flat.clone()).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), flat);
    assert_eq!(decoded.into_draft().unwrap().mssql_suspect_pages(), Some(&read));

    let mut bad = flat.clone();
    bad["native"]["facts"]["suspect_pages"]["rows"][0]["row"]["database"] = serde_json::json!("unrelated");
    assert!(serde_json::from_value::<crate::Snapshot>(bad).is_err());
    draft.mssql_mut().unwrap().suspect_pages = None;
    assert!(serde_json::to_value(draft).unwrap().pointer("/native/facts/suspect_pages").is_none());
}

fn published(source: &CollectionDescription) -> culprit_model::Result<serde_json::Value> {
    use culprit_evidence::analytical::publication::{PublicationDomain, PublicationSource};
    crate::evidence::NativePublication.observation(PublicationSource::new(source))
}

#[test]
fn publication_and_selected_replay_require_the_same_original_authority() {
    let source = fixture_source();
    let original = serde_json::to_vec(&source).unwrap();
    let sample = row(point());
    let public = published(&source).unwrap();
    assert_eq!(
        public,
        serde_json::json!({
            "kind": "suspect-pages-context",
            "data": {"snapshot": source.observation.snapshot().unwrap(), "database_writable": true}
        })
    );
    let read = retained_suspect_pages(&source, &[&sample], true).unwrap();
    assert_eq!(read.rows, [point()]);
    assert_eq!(serde_json::to_vec(&source).unwrap(), original);

    let reject = |source: CollectionDescription| {
        assert!(retained_suspect_pages(&source, &[&sample], true).is_err());
        assert!(published(&source).is_err());
    };
    let mut foreign_target = source.clone();
    let CollectionTarget::Database(target) = &mut foreign_target.target else { unreachable!() };
    target.engine = culprit_portable_roster::engine_ids::POSTGRES;
    reject(foreign_target);
    reject(CollectionDescription { source: "another-capture".into(), ..source.clone() });
    reject(CollectionDescription { partition: SourcePartition::Target, ..source.clone() });
    let mut foreign_dataset = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut foreign_dataset.observation else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Operational;
    reject(foreign_dataset);
    let mut wrong_role = source;
    let SourceObservation::Snapshot {
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope { database_writable, .. })),
        ..
    } = &mut wrong_role.observation
    else {
        unreachable!()
    };
    *database_writable = false;
    reject(wrong_role);
}

#[test]
fn unavailable_history_can_publish_without_a_row_but_an_empty_aggregate_is_not_a_measurement() {
    let mut source = fixture_source();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records = 0;
    snapshot.sources[0] = StateSourceCoverage::unavailable(
        crate::source_id::SUSPECT_PAGES.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let public = published(&source).unwrap();
    assert_eq!(public["data"]["snapshot"], serde_json::to_value(source.observation.snapshot().unwrap()).unwrap());
    assert!(retained_suspect_pages(&source, &[], true).unwrap().rows.is_empty());
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.sources[0] = StateSourceCoverage::collected(crate::source_id::SUSPECT_PAGES.into(), 0);
    assert_eq!(snapshot.sources[0].state, SourceState::Empty);
    assert!(retained_suspect_pages(&source, &[], true).is_err());
    assert!(published(&source).is_err());
}

#[test]
fn the_selected_capture_name_cannot_be_reused_for_an_unrelated_history() {
    use crate::retained_synthesis::collected_evidence::native_operations::DeclaredCapture;
    use culprit_protocol::SampleHistoryDescription;

    let roster = culprit_portable_roster::builtin_roster();
    let mut source = fixture_source();
    let owner = crate::test_support::engine(&roster, &source.target.engine());
    source.observation = SourceObservation::retained_samples(SampleHistoryDescription {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T06:01:00Z".into(),
        observed_at: "2020-01-01T06:02:00Z".into(),
        available_from: None,
        available_until: None,
        expected_samples: 0,
        nominal_period_ms: Some(15000),
    });
    assert!(DeclaredCapture::admit(&source, owner).is_err());
    assert!(published(&source).is_err());

    source.source = "unrelated-history".into();
    assert!(DeclaredCapture::admit(&source, owner).unwrap().is_none());
    assert_eq!(published(&source).unwrap()["kind"], "retained-samples");
}

#[test]
fn a_declared_row_cannot_replay_as_an_unregistered_operational_sample() {
    let source = fixture_source();
    let record = TelemetryRecord::Operational(row(point()));
    record.validate_retained_native_row(&source).unwrap();
    let mut snapshot = source.observation.snapshot().unwrap().clone();
    snapshot.dataset = SnapshotDataset::Operational;
    let unrelated = CollectionDescription {
        observation: SourceObservation::plain_snapshot(snapshot),
        source: "other-operational-read".into(),
        ..source
    };
    assert!(record.validate_retained_native_row(&unrelated).is_err());
}
