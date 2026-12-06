use super::super::*;
use super::fixtures::*;
use culprit_core::{Environment, SNAPSHOT_FORMAT, ServerInfo, SnapshotDraft as Snapshot};
use culprit_model::{Counter, UtcInstant};
use culprit_mssql::{
    read_contract,
    suspect_pages::{self, READ, SuspectPageRow, SuspectPagesRead, SuspectPagesScope},
};
use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages)),
        budget: CollectionBudget::default(),
    }
}

fn replies() -> Replies {
    vec![
        Ok(vec![edition(3)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![suspect_local_authority(3, "2020-01-01T06:00:00Z")]),
        Ok(vec![clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(vec![suspect_page_row(0, 3)]),
        Ok(vec![clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![suspect_local_authority(3, "2020-01-01T06:00:02Z")]),
    ]
}

fn scan_snapshot(native_error: i64, active: u64, total: u64, taken_at: &str, target: CollectionTarget) -> Snapshot {
    let observed = UtcInstant::parse("2020-01-01T06:00:00.5000000Z").unwrap();
    let mut coverage = culprit_model::Coverage::default();
    let (source, rows, database_writable) = if native_error == 0 {
        let row = SuspectPageRow {
            database: "shop".into(),
            native_database_id: 7,
            database_writable: Some(true),
            active_rows: Counter::new(active),
            retained_rows: Counter::new(total),
            last_reported_time_without_offset: (active != 0).then(|| "2019-12-30T15:00:00.123".into()),
        };
        let point = suspect_pages::sample(row, observed.clone()).unwrap();
        coverage.completed(&READ.source, 1);
        (StateSourceCoverage::collected(READ.source.name.into(), 1), vec![point], Some(true))
    } else {
        let error = Error::new(ErrorCode::PermissionDenied, culprit_model::t!("view.suspect_pages.unavailable"));
        coverage.source_failed(&READ.source, &error);
        (
            StateSourceCoverage::unavailable(
                READ.source.name.into(),
                ErrorCode::PermissionDenied,
                Some(CollectionStop::SourceUnavailable),
            ),
            vec![],
            None,
        )
    };
    let read: SuspectPagesRead = CapturedReadFields {
        description: CollectionDescriptionFields {
            target: read_contract::target(&target).unwrap(),
            partition: SourcePartition::Target,
            source: READ.source_id(),
            continuity: SourceContinuity::Unverified,
            observation: ObservationFrame::Snapshot {
                observed_from: observed.clone(),
                observed_until: observed,
                records: source.records,
                sources: vec![source.clone()],
            },
            scope: SuspectPagesScope::Scan { database_writable },
        },
        rows,
        read_complete: true,
    };
    let identity = target.database().cloned();
    Snapshot {
        observations: vec![],
        suspect_pages: Some(read),
        format: SNAPSHOT_FORMAT,
        id: "scripted-suspect-pages-scan".into(),
        connection: "scripted".into(),
        environment: Environment::Local,
        taken_at: taken_at.into(),
        duration_ms: 0.0,
        server: ServerInfo {
            engine: engine_ids::MSSQL,
            product: "scripted".into(),
            version: "16".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "shop".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            capabilities: vec![],
            missing: vec![],
        },
        runtime_populations: None,
        workload: None,
        tables: vec![],
        indexes: vec![],
        columns: vec![],
        foreign_keys: vec![],
        missing_indexes: vec![],
        statistics: vec![],
        waits: vec![],
        resources: vec![],
        settings: vec![],
        notes: vec![],
        pressure: None,
        options: None,
        query_families: vec![],
        plan_cache: None,
        tuning: None,
        deadlocks: None,
        constraints: vec![],
        histograms: None,
        escalations_before: None,
        compilations_before: None,
        contention_before: None,
        evictions_before: None,
        sizes_before: None,
        sources: coverage.outcomes(),
        identity,
    }
}

#[tokio::test]
async fn selected_suspect_pages_compose_retained_view_and_refuse_changed_generation() {
    let request = request();
    let (mut source, trace) = source(replies(), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let [TelemetryRecord::Operational(row)] = rows.as_slice() else { panic!() };
    let point = suspect_page_sample(row).unwrap();
    assert_eq!((point.row.active_rows.get(), point.row.retained_rows.get()), (0, 3));
    assert_eq!(
        retained_suspect_pages(&description, &[row], true).unwrap().rows.as_slice(),
        std::slice::from_ref(point)
    );
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let mut final_changed = replies();
    final_changed[10] = Ok(vec![replace(
        &suspect_local_authority(3, "2020-01-01T06:00:02Z"),
        &[("database_guid", Val::Text(PHYSICAL_GUID.into()))],
    )]);
    let (mut source, trace) = super::super::source(final_changed, &request, Some(1));
    let description = source.describe().await.unwrap();
    let delivery = source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let CollectionRead::Page { records, next_cursor } = delivery else { panic!() };
    assert!(next_cursor.is_none());
    let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!() };
    let point = suspect_page_sample(row).unwrap();
    assert_eq!(
        retained_suspect_pages(&description, &[row], true).unwrap().rows.as_slice(),
        std::slice::from_ref(point)
    );
    let completion = source.finish().await.unwrap();
    assert_eq!(completion, SourceCompletion::Changed);
    assert!(!completion.is_verified());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let mut fenced = replies();
    fenced[6] = Ok(vec![replace(&suspect_page_row(0, 3), &[("native_database_id", Val::Int(8))])]);
    let (mut source, trace) = super::super::source(fenced, &request, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn suspect_pages_scan_and_selected_replay_agree_on_positive_zero_and_denial() {
    let roster = culprit_portable_roster::builtin_roster();
    for (native_error, active, total) in [(0, 2, 4), (0, 0, 0), (229, 0, 0)] {
        let batch = replace(&suspect_page_row(active, total), &[("native_error", Val::Int(native_error))]);
        let mut data = replies();
        data[6] = Ok(vec![batch]);
        let (mut session, _) = source(data, &request(), Some(1));
        let description = session.describe().await.unwrap();
        let pages = drain_stream(session.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(session.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(session.close().await, SourceShutdown::Quiescent);

        let owner = roster.require(&description.target.engine()).unwrap();
        let capture = CaptureIdentity {
            observation_id: "typed-selected-original".into(),
            revision: Some(CaptureRevision {
                outbox_id: "suspect-pages-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let manifest_sha256 = digest(b"suspect-pages-manifest");
        let originals: Vec<_> = pages
            .into_iter()
            .map(|record| {
                let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
                let reference =
                    DiagnosticEvidenceRef::from_export(&description, &manifest_sha256, &exported, 0).unwrap();
                let encoded = serde_json::to_vec(&exported).unwrap();
                let original = ExportedRecord::decode_current(&encoded).unwrap();
                reference.validate_canonical_record(&description, &original.record).unwrap();
                assert_eq!(serde_json::to_vec(&original).unwrap(), encoded);
                original
            })
            .collect();
        let observations = originals.iter().map(|original| original.record.operational().unwrap()).collect::<Vec<_>>();
        let retained = retained_suspect_pages(&description, &observations, true).unwrap();

        let snapshot = scan_snapshot(
            native_error,
            active as u64,
            total as u64,
            "2020-01-01T06:00:02Z",
            description.target.clone(),
        );
        let scan = snapshot.mssql_suspect_pages().unwrap();
        assert_eq!(scan.rows, retained.rows);
        assert_eq!(scan.rows.len(), usize::from(native_error == 0));
        let live = culprit_core::analysis::suspect_pages::explain_snapshot(&snapshot).unwrap().unwrap();
        let replay = suspect_pages::from_retained(&retained).unwrap();
        assert_eq!(live.header.status, replay.header.status);
        assert_eq!(live.header.observed_rows, replay.header.observed_rows);
        assert_eq!(live.body.summary, replay.body.summary);
        assert_eq!(live.header.unavailable_reasons, replay.header.unavailable_reasons);
        for field in ["active_rows", "retained_rows", "observed_at", "last_active_at"] {
            assert_eq!(live.text(field), replay.text(field), "{field}");
        }
        assert!(live.header.provenance.scan_id.is_some());
        assert!(replay.header.provenance.scan_id.is_none());
        let count = replay.text("active_rows").map(|value| value.to_string());
        assert_eq!(count, (native_error == 0).then(|| active.to_string()));
    }
}
