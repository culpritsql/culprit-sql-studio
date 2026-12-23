use super::explain_snapshot;
use crate::{
    ProviderAcquisitionReport, ProviderAcquisitionSummary, ProviderReaderSummary, RecordedProviderAcquisition,
    telemetry::ReadWorkSummary,
};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
use culprit_protocol::ReadQueryMetrics;
use culprit_protocol::SourceAdmissionRoute;
use culprit_protocol::provider_observation::{
    ProviderReadCoverage, ProviderReadDisposition, ProviderReadKind, ProviderReaderDisposition, ProviderSetupAccounting,
};

fn summary() -> ProviderAcquisitionSummary {
    let template = ReadQueryMetrics {
        template_id: digest(b"SELECT $1"),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        completed_tasks: 1,
        failures: 0,
        timeouts: 0,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![],
        rows_decoded: culprit_model::Counter::new(0),
        charged_value_bytes: culprit_model::Counter::new(0),
        client_elapsed_ms: 2.0,
        slowest: None,
    };
    let work = ReadWorkSummary {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        templates: vec![template],
        native_session_work: None,
    };
    ProviderAcquisitionSummary {
        observation_id: "0123456789abcdef0123456789abcdef".into(),
        kind: ProviderReadKind::Scan,
        route: Some(SourceAdmissionRoute::SavedConnection { name: "pg-demo".into() }),
        engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
        client_started_at: "2026-11-21T00:00:00Z".into(),
        client_finished_at: "2026-11-21T00:00:01Z".into(),
        client_elapsed_ms: 2.0,
        native_disposition: ProviderReadDisposition::Quiescent,
        coverage: ProviderReadCoverage::Complete,
        factory: None,
        original_failure: None,
        finalization_failure: None,
        readers: vec![ProviderReaderSummary {
            reader_id: 1,
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            setup_accounting: ProviderSetupAccounting::IncludedInReaderWork,
            queries: Some(3),
            setup_queries: None,
            work: Some(Box::new(work)),
            setup_work: None,
            disposition: ProviderReaderDisposition::Quiescent,
        }],
        omitted_readers: 0,
    }
}
#[test]
fn saved_current_observation_rereads_without_credentials_and_sharing_withdraws_it_indivisibly() {
    let raw = summary();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.set_provider_acquisition(Some(Box::new(RecordedProviderAcquisition::Available {
        summary: Box::new(raw.clone()),
    })));
    let decoded: crate::SnapshotDraft = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let report = explain_snapshot(&decoded).unwrap();
    assert!(matches!(*report, ProviderAcquisitionReport::Available { .. }));
    let shared = {
        let snapshot: &crate::SnapshotDraft = &decoded;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
    };
    assert!(matches!(shared.provider_acquisition(), Some(RecordedProviderAcquisition::Unavailable { .. })));
    assert!(matches!(*explain_snapshot(&shared).unwrap(), ProviderAcquisitionReport::Unavailable { .. }));
    assert!(!serde_json::to_string(&shared).unwrap().contains(&raw.observation_id));
    assert!(matches!(snapshot.provider_acquisition(), Some(RecordedProviderAcquisition::Available { .. })));
}
