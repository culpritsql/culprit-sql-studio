use super::{PageTaskHolderFocus, fixture};
use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, PageWaitObservation, SnapshotDataset};
use crate::telemetry::{ExportedRecord, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity};

const FIRST: &str = "5:1:42 (LATCH 0x0000000000000044: Class: BUFFER KP: 0 SH: 0 UP: 0 EX: 1 DT: 0 Sublatch: 0 HasWaiters: 1 Task: 0x0000000000000098 AnyReleasor: 0)";
const LAST: &str = "5:1:42 (LATCH 0x0000000000000044: Class: BUFFER KP: 0 SH: 0 UP: 0 EX: 1 DT: 0 Sublatch: 0 HasWaiters: 0 Task: 0x0000000000000099 AnyReleasor: 1)";

// Keep the receipt bound to the exact raw resource so the coordinate checks
// below cannot succeed merely because a different page key was rejected.
fn original_with_resource(resource: &str) -> (PageTaskHolderFocus, PageWaitObservation) {
    let (mut focus, _, value) = fixture();
    focus.task.resource.native.id = resource.into();
    let mut original = *value.page.unwrap();
    original.resource = focus.task.resource.clone();
    original.observed_from = focus.task.observed_at.clone();
    original.observed_until = focus.original_observed_until.clone();
    original.task_wait = Some(focus.task.clone());
    original.before_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:00.3Z".into();
    original.after_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:00.7Z".into();
    let NativeRecordIdentity::Operational { key, .. } = &mut focus.page.native_key else { unreachable!() };
    *key = original.key().unwrap();
    (focus, original)
}

#[test]
fn original_page_receipts_keep_exact_raw_task_resource_even_when_current_page_comparison_is_semantic() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut focus, original) = original_with_resource("5:1:42");
    let source = CollectionDescription {
        target: focus.participant.target.clone(),
        partition: focus.participant.partition.clone(),
        source: original.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: original.observed_from.clone(),
                observed_until: original.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(original.source.clone(), 1, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                original_activity: Some(focus.participant.parent.capture_ref()),
                database_writable: focus.participant.database_writable,
            }),
        ),
    };
    let exported = ExportedRecord::new_in(
        &source,
        &focus.page.capture,
        TelemetryRecord::Operational(crate::Observation::sample(
            original.source.clone(),
            original.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(
                Box::new(original.clone()),
            ))),
        )),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    focus.page = DiagnosticEvidenceRef::from_export(&source, &focus.page.manifest_sha256, &exported, 0).unwrap();
    assert!(focus.matches_page(&source, &original, &focus.page));

    let mut altered = original;
    altered.resource.native.id = FIRST.into();
    altered.task_wait.as_mut().unwrap().resource.native.id = FIRST.into();
    assert!(altered.is_valid());
    assert!(culprit_mssql::request_work::page_waits::same_sql_server_page(&altered.resource, &focus.task.resource));
    assert!(!focus.matches_page(&source, &altered, &focus.page));
}
