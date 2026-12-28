use super::super::*;
use super::fixtures::*;
use crate::mssql::MssqlSnapshotDraftExt as _;
use culprit_core::telemetry::NativeDataset;
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::SourceState, error::ErrorCode, error_detail::CollectionStop,
    plan::digest,
};
use culprit_mssql::suspect_pages;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_provider::native_test_support::suspect_pages_scan;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourceShutdown, TelemetryStream,
    captured_snapshot::CapturedPopulation,
};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::SuspectPages,
        ))),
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

#[tokio::test]
async fn selected_suspect_pages_compose_retained_view_and_refuse_changed_generation() {
    let request = request();
    let (mut source, trace) = source(replies(), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let [TelemetryRecord::Operational(row)] = rows.as_slice() else { panic!() };
    let point = suspect_pages::recorded_sample(row).unwrap();
    assert_eq!((point.row.active_rows.get(), point.row.retained_rows.get()), (0, 3));
    description.validate_population([row], true).unwrap();
    let mut foreign = point.row.clone();
    foreign.database = "foreign".into();
    let foreign = suspect_pages::sample(foreign, point.observed_at.clone()).unwrap();
    let (name, key) = (foreign.source.as_str().to_owned(), foreign.key.clone());
    let foreign = crate::mssql::MssqlFact::MssqlSuspectPages(Box::new(foreign));
    let other = culprit_core::Observation::engine_sample(name, key, foreign.into());
    assert!(other.is_valid());
    assert!(description.validate_population([&other], true).is_err());
    assert_eq!(
        suspect_pages::read_rows(&description, &[row], true).unwrap().rows.as_slice(),
        std::slice::from_ref(point)
    );
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let mut denied = replies();
    denied[6] = Ok(vec![replace(&suspect_page_row(0, 0), &[("native_error", Val::Int(229))])]);
    let (mut denied_src, _) = super::super::source(denied, &request, Some(1));
    let description = denied_src.describe().await.unwrap();
    let coverage = &description.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert!(drain_stream(denied_src.as_mut(), TelemetryStream::OperationalSamples).await.is_empty());
    assert_eq!(denied_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(denied_src.query_count(), 11);
    assert_eq!(denied_src.close().await, SourceShutdown::Quiescent);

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
    let point = suspect_pages::recorded_sample(row).unwrap();
    assert_eq!(
        suspect_pages::read_rows(&description, &[row], true).unwrap().rows.as_slice(),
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
        data[6] = Ok(vec![batch.clone()]);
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
        let retained = suspect_pages::read_rows(&description, &observations, true).unwrap();

        let acquisition =
            suspect_pages_scan::operational_scan_acquisition("2020-01-01T06:00:02Z", description.target.clone(), batch)
                .await;
        let snapshot = crate::mssql::snapshot::bind(acquisition, &SnapshotOptions::default())
            .unwrap()
            .compose(owner, &roster)
            .unwrap();
        let scan = snapshot.mssql_suspect_pages().unwrap();
        assert_eq!(scan.rows, retained.rows);
        assert_eq!(scan.rows.len(), usize::from(native_error == 0));
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
        let live = report.sections.section(suspect_pages::SOURCE).unwrap();
        let replay = suspect_pages::from_retained(&retained).unwrap();
        assert_eq!(live.header.status, replay.header.status);
        assert_eq!(live.header.observed_rows, replay.header.observed_rows);
        assert_eq!(live.body.summary, replay.body.summary);
        assert_eq!(live.header.unavailable_reasons, replay.header.unavailable_reasons);
        for field in ["active_rows", "retained_rows", "observed_at", "last_active_at"] {
            assert_eq!(live.value(field), replay.value(field), "{field}");
        }
        assert!(live.header.provenance.scan_id.is_some());
        assert!(replay.header.provenance.scan_id.is_none());
        let count = replay.value("active_rows").map(culprit_model::SectionCell::shown);
        assert_eq!(count, (native_error == 0).then(|| active.to_string()));
    }
}
