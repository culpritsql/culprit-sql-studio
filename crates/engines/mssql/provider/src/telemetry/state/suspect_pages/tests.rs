use super::super::*;
use crate::telemetry::local_point::fixtures::{Bound, capture};
use crate::{
    backup_history::tests as backup_fixtures,
    instance::test_support::{epoch, metadata},
    read::ReadResult,
    resources::test_support::{FakeRead, instance_pressure_row, replace},
    value::{Rec, Val},
};
use culprit_core::SourceState;
use culprit_core::telemetry::MssqlDataset;
use culprit_mssql_knowledge::local_point::LocalPoint;
use std::sync::atomic::Ordering;
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages)),
        budget: CollectionBudget::default(),
    }
}
fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![backup_fixtures::local(3, "2020-01-01T06:00:00Z")]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![replace(
            &crate::operations::native::suspect_pages::tests::row(0, 3),
            &[("database_name", Val::Text("shop".into()))],
        )]),
        Ok(vec![super::super::tests::clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![backup_fixtures::local(3, "2020-01-01T06:00:02Z")]),
    ]
}
fn source(rows: Vec<ReadResult<Vec<Rec>>>) -> Bound {
    capture(FakeRead::new(rows).with_generation(1), LocalPoint::SuspectPages, &request()).0
}
async fn page(source: &mut Bound) -> Vec<TelemetryRecord> {
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(next_cursor.is_none());
    records
}
#[tokio::test]
async fn selected_history_uses_existing_one_native_aggregate_and_original_final_owner() {
    let (mut source, trace) =
        capture(FakeRead::new(replies()).with_generation(1), LocalPoint::SuspectPages, &request());
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request()).is_ok());
    let rows = page(&mut source).await;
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
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    assert_eq!(
        trace.calls.lock().unwrap().iter().filter(|call| call.sql.contains("FROM msdb.dbo.suspect_pages")).count(),
        1
    );
}
#[tokio::test]
async fn original_denial_is_separate_from_empty_and_never_adds_a_fallback_dispatch() {
    let mut rows = replies();
    rows[6] = Ok(vec![replace(
        &crate::operations::native::suspect_pages::tests::row(0, 0),
        &[("native_error", Val::Int(229))],
    )]);
    let mut source = source(rows);
    let description = source.describe().await.unwrap();
    let coverage = &description.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.error_code, Some(culprit_core::ErrorCode::PermissionDenied));
    assert!(page(&mut source).await.is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn suspect_pages_scan_and_selected_replay_agree_on_positive_zero_and_denial() {
    use culprit_core::telemetry::retained_suspect_pages;
    use culprit_mssql_knowledge::suspect_pages;

    for (native_error, active, total) in [(0, 2, 4), (0, 0, 0), (229, 0, 0)] {
        let batch = replace(
            &crate::operations::native::suspect_pages::tests::row(active, total),
            &[("database_name", Val::Text("shop".into())), ("native_error", Val::Int(native_error))],
        );
        let mut replies = replies();
        replies[6] = Ok(vec![batch.clone()]);
        let mut session = source(replies);
        let description = session.describe().await.unwrap();
        let pages = page(&mut session).await;
        assert_eq!(session.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(session.close().await, SourceShutdown::Quiescent);

        let roster = crate::native_roster();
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

        let snapshot =
            crate::operations::tests::scan_suspect_pages(batch, "2020-01-01T06:00:02Z", description.target.clone())
                .await;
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

#[tokio::test]
async fn point_id_role_native_clock_socket_or_final_database_change_refuses_original_capture() {
    for change in ["id", "role", "clock", "socket", "final-generation"] {
        let mut rows = replies();
        if change == "final-generation" {
            rows[10] = Ok(vec![replace(
                &backup_fixtures::local(3, "2020-01-01T06:00:02Z"),
                &[("database_guid", Val::Text(backup_fixtures::PHYSICAL.into()))],
            )]);
        } else if change != "socket" {
            let (name, value) = match change {
                "id" => ("native_database_id", Val::Int(8)),
                "role" => ("updateability", Val::Text("READ_ONLY".into())),
                _ => ("observed_at", Val::Text("2019-01-01T00:00:00Z".into())),
            };
            let point = replace(
                &crate::operations::native::suspect_pages::tests::row(0, 3),
                &[("database_name", Val::Text("shop".into())), (name, value)],
            );
            rows[6] = Ok(vec![point]);
        }
        let mut io = FakeRead::new(rows).with_generation(1);
        if change == "socket" {
            io = io.change_generation_at(7);
        }
        let (mut source, trace) = capture(io, LocalPoint::SuspectPages, &request());
        if change == "final-generation" {
            let description = source.describe().await.unwrap_or_else(|error| {
                panic!("{change}: original description must precede the later change: {:?}", error.code)
            });
            let delivery = source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap_or_else(|error| {
                panic!("{change}: original provisional page must be readable: {:?}", error.code)
            });
            let CollectionRead::Page { records, next_cursor } = delivery else {
                panic!("{change}: expected one original provisional page");
            };
            assert!(next_cursor.is_none(), "{change}: the singleton page must reach EOF");
            let [TelemetryRecord::Operational(row)] = records.as_slice() else {
                panic!("{change}: exactly one original provisional fact must be retained");
            };
            let point = suspect_page_sample(row).unwrap();
            assert_eq!(
                retained_suspect_pages(&description, &[row], true).unwrap().rows.as_slice(),
                std::slice::from_ref(point)
            );
            // A successful recheck can observe a different owner. Changed is the explicit nonverified
            // completion; the coordinator refuses publication of this provisional page.
            let completion = source.finish().await.unwrap_or_else(|error| {
                panic!("{change}: this native recheck succeeds and reports a changed owner: {:?}", error.code)
            });
            assert_eq!(
                completion,
                SourceCompletion::Changed,
                "{change}: changed database generation must refuse completion"
            );
            assert!(!completion.is_verified(), "{change}: provisional rows cannot acquire verified publication");
            assert_eq!(source.query_count(), 11, "{change}: the same original owner must perform the final recheck");
        } else {
            let error =
                source.describe().await.expect_err(&format!("{change}: changed point owner must fence description"));
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{change}");
            assert!(
                source.read_page(TelemetryStream::OperationalSamples, None).await.is_err(),
                "{change}: a fenced source must expose no page"
            );
            assert_eq!(source.query_count(), 7, "{change}: refusal must not dispatch a later clock or recheck");
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent, "{change}: the original reader must settle");
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1, "{change}: the same source must close exactly once");
    }
}
