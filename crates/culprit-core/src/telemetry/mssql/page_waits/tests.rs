use super::{PageWaitObservation, PageWaitSnapshot};
use crate::telemetry::{ActivityObservation, TelemetryRecord};
use culprit_model::plan::{ActivityClient, DefinitionPayload, REDACTION_VERSION, digest};
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_mssql::request_work::page_waits::{MappedPageIdentity, MappedPageTarget};
use culprit_mssql::test_support::page_waits::{self as fixtures, SOURCE, target};
mod index_operations;
mod shared;
mod writers;
pub(super) use culprit_mssql::test_support::page_waits::shared_target;
pub(super) use writers::bind_participant;

/// The fixtures have no session context and no lock, so nothing of SQL Server's own needs a place here.
pub(super) fn bind_point(point: MssqlActivityPoint) -> ActivityObservation {
    assert!(point.session_context.is_none() && point.waiting_on_lock.is_none());
    point.map_native(|_| None, |_| unreachable!())
}

fn observation() -> PageWaitObservation {
    fixtures::observation().map_request(bind_point)
}

fn snapshot() -> PageWaitSnapshot {
    let read = fixtures::snapshot();
    PageWaitSnapshot {
        source: read.source,
        observed_from: read.observed_from,
        observed_until: read.observed_until,
        observations: read.observations.into_iter().map(|row| row.map_request(bind_point)).collect(),
    }
}

#[test]
fn ordinary_redaction_preserves_native_client_context_and_the_payload_inventory_uses_the_same_statement() {
    let mut value = observation();
    value.request.database = Some("private-page-database-canary".into());
    let sql = "SELECT * FROM orders WHERE name=N'page-query-canary'";
    value.request.statement = DefinitionPayload::Available {
        text: sql.into(),
        sha256: culprit_model::Digest::sha256(sql.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    value.request.client = Some(ActivityClient {
        application: Some("page-application-canary".into()),
        user: Some("page-user-canary".into()),
        host: Some("page-host-canary".into()),
    });
    let key = value.key().unwrap();
    let redaction_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    value.redact_for_grammar(redaction_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar());
    assert!(value.is_valid());
    assert_eq!(value.key().unwrap(), key);
    assert_eq!(value.request.client.as_ref().unwrap().application.as_deref(), Some("page-application-canary"));
    assert!(
        matches!(&value.request.statement, DefinitionPayload::Available { text, .. } if !text.contains("page-query-canary"))
    );
    let record = TelemetryRecord::Operational(crate::Observation::sample(
        SOURCE,
        key,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(
            value,
        )))),
    ));
    assert!(record.is_valid());
    let fields = record.definition_payloads().collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    let json = serde_json::json!({"record": &record});
    assert_eq!(json.pointer(fields[0].pointer.as_ref()).unwrap(), &serde_json::to_value(fields[0].payload).unwrap());
}

fn demo_snapshot() -> crate::SnapshotDraft {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json"))).unwrap()
}

fn attach_page_waits(original: &mut crate::SnapshotDraft, evidence: &mut PageWaitSnapshot) {
    for row in &mut evidence.observations {
        row.request.database = Some(original.server.database.clone());
    }
    assert!(evidence.is_valid_for_database(&original.server.database));
    culprit_mssql::facts::scan::set_page_waits(original, Some(evidence.clone())).unwrap();
}

#[test]
fn a_shared_page_wait_shows_its_client_and_hides_the_values_of_its_statement() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original = demo_snapshot();
    let mut evidence = snapshot();
    evidence.source = "private-page-source-canary".into();
    for row in &mut evidence.observations {
        row.source.clone_from(&evidence.source);
    }
    let row = &mut evidence.observations[0];
    let sql = "SELECT * FROM orders WHERE name=N'page-query-canary'";
    row.request.statement = DefinitionPayload::Available {
        text: sql.into(),
        sha256: culprit_model::Digest::sha256(sql.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    row.request.client = Some(ActivityClient {
        application: Some("page-application-canary".into()),
        user: Some("page-user-canary".into()),
        host: Some("page-host-canary".into()),
    });
    attach_page_waits(&mut original, &mut evidence);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("page-query-canary"));
    let shared_evidence = culprit_mssql::facts::scan::page_waits(&shared).unwrap();
    assert!(shared_evidence.is_valid());
    let shared_row = &shared_evidence.observations[0];
    assert_eq!(shared_row.request.client, evidence.observations[0].request.client);
    assert_eq!(shared_row.source, evidence.source);
    assert_eq!(shared_row.request.key, evidence.observations[0].request.key);
    assert_eq!(shared_row.resource, evidence.observations[0].resource);
    assert_eq!(shared_row.target.as_ref().unwrap().header, evidence.observations[0].target.as_ref().unwrap().header);
    assert_eq!(culprit_mssql::facts::scan::page_waits(&original).unwrap(), &evidence);
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn original_page_header_can_only_be_admitted_by_its_sql_server_owner() {
    let owner = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let foreign = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let value = target();
    let bytes = serde_json::to_vec(&value).unwrap();
    let restored: MappedPageTarget = serde_json::from_slice(&bytes).unwrap();
    assert!(restored.is_valid());
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    assert!(owner.admit_value(&restored).is_ok());
    assert!(foreign.admit_value(&restored).is_err());
}

#[test]
fn restored_native_page_row_cannot_borrow_a_different_source_or_sample_key() {
    let point = observation();
    let row = crate::Observation::engine_sample(
        point.source.clone(),
        point.key().unwrap(),
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(point))),
    );
    let bytes = serde_json::to_vec(&row).unwrap();
    let mut restored: crate::Observation = serde_json::from_slice(&bytes).unwrap();
    assert!(restored.is_valid());
    restored.source = "another-page-source".into();
    assert!(!restored.is_valid());
    restored.source = row.source;
    restored.key = digest(b"another-native-page");
    assert!(!restored.is_valid());
}
