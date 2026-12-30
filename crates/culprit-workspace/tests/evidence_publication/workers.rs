use crate::capture_fixtures::mssql_test_ext::{MssqlReadableSecondaryRecoveryPoint, MssqlWorkerStarvationPoint};
use culprit_core::telemetry::publication::project_record;
use culprit_core::telemetry::*;
use culprit_model::{native_counters::NativeCounterSet, replication::NativeReplicationSample};
use culprit_postgres_knowledge::secondary_recovery::PostgresRecoveryEndpoint;
use culprit_protocol::secondary_recovery::SecondaryRecoveryPoint;

/// PostgreSQL's two reads of a replica, as the host saves them.
type ReplicaPoint =
    SecondaryRecoveryPoint<ActivityRequestFocus, PostgresRecoveryEndpoint<NativeCounterSet, NativeReplicationSample>>;

#[test]
fn public_recovery_context_keeps_values_without_copying_private_request_or_source_authority() {
    use crate::capture_fixtures::readable_secondary_recovery::ReadableSecondaryCase as Case;
    use crate::capture_fixtures::readable_secondary_recovery::readable_secondary_evidence;
    for case in [Case::PostgresRelation, Case::MssqlRedo] {
        let (source, records) = readable_secondary_evidence(case);
        let original = serde_json::to_value(&records[0]).unwrap();
        let prepared = project_record(&records[0], &source).unwrap();
        let details = prepared.get("Details").unwrap();
        assert!(details["context"].get("target").is_none());
        assert!(details["context"].get("partition").is_none());
        assert!(details["focus"].get("original").is_none());
        assert_eq!(details["focus"].as_object().unwrap().len(), 3);
        assert!(
            prepared.get("DefinitionPayloads").unwrap().as_array().unwrap().is_empty(),
            "the withheld private focus cannot leave a dangling public SQL locator"
        );
        assert!(serde_json::from_value::<ReplicaPoint>(details.clone()).is_err());
        assert!(serde_json::from_value::<MssqlReadableSecondaryRecoveryPoint>(details.clone()).is_err());
        assert_eq!(serde_json::to_value(&records[0]).unwrap(), original, "curation does not mutate native receipts");
    }
}
#[test]
fn public_worker_details_retain_values_and_clocks_without_native_target_member_or_authority() {
    for shared in [false, true] {
        let (source, records) = crate::capture_fixtures::worker_starvation::worker_starvation_evidence(shared);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlWorkerStarvation(point),
                )),
            ..
        }) = &records[0]
        else {
            panic!()
        };
        let original = point.as_ref().clone();
        let prepared = project_record(&records[0], &source).unwrap();
        let projected = prepared.get("Details").unwrap().clone();
        assert!(projected["context"].get("target").is_none());
        assert!(projected["context"].get("partition").is_none());
        assert_eq!(projected["worker_scope"].as_object().unwrap().len(), 1);
        assert_eq!(projected["threadpool_waits"][0]["elapsed_ms"], "9007199254740993");
        assert_eq!(projected["context"]["observed_from"], original.context.observed_from);
        assert!(
            projected["requests"][0]["observation"]["statement"].get("text").is_none(),
            "privacy curation preserves existing payload preview preparation"
        );
        assert!(
            serde_json::from_value::<MssqlWorkerStarvationPoint>(projected).is_err(),
            "public locators are not native authority"
        );
        assert_eq!(point.as_ref(), &original);
        let capture = culprit_model::CaptureIdentity { observation_id: "worker-context".into(), revision: None };
        ExportedRecord::new(&source, &capture, records[0].clone()).unwrap();
    }
}

#[test]
fn recovery_points_preserve_the_original_wire_order_and_require_two_settled_endpoints() {
    use crate::capture_fixtures::MssqlFact;
    use crate::capture_fixtures::readable_secondary_recovery::{
        ReadableSecondaryCase as Case, readable_secondary_evidence,
    };
    use culprit_core::{ObservationBody, facts::EngineFact};
    use culprit_postgres_knowledge::facts::PostgresFact;
    use culprit_protocol::secondary_recovery::{RecoveryEndpoint, SecondaryRecoveryPoint};
    use serde::{Serialize, Serializer, ser::SerializeStruct};

    fn verify<E: RecoveryEndpoint + Serialize>(point: &mut SecondaryRecoveryPoint<ActivityRequestFocus, E>) {
        assert!(point.verified_window().is_some());
        let mut original = Vec::new();
        let mut serializer = serde_json::Serializer::new(&mut original);
        let mut fields = serializer.serialize_struct("Recovery", 9).unwrap();
        fields.serialize_field("context", &point.context).unwrap();
        fields.serialize_field("focus", &point.focus).unwrap();
        fields.serialize_field("observed_at", &point.observed_at).unwrap();
        fields.serialize_field("checked_until", &point.checked_until).unwrap();
        fields.serialize_field("binding", &point.binding).unwrap();
        fields.serialize_field("membership", &point.membership).unwrap();
        fields.serialize_field("request_end", &point.request_end).unwrap();
        fields.serialize_field("before", &point.before).unwrap();
        fields.serialize_field("after", &point.after).unwrap();
        fields.end().unwrap();
        assert_eq!(serde_json::to_vec(point).unwrap(), original);

        std::mem::swap(&mut point.before, &mut point.after);
        assert!(point.verified_window().is_none());
        assert!(point.native_blocking_readers().is_empty());
        std::mem::swap(&mut point.before, &mut point.after);
        point.after = None;
        assert!(point.verified_window().is_none());
        assert!(point.key().is_err());
    }

    for case in [Case::PostgresRelation, Case::MssqlRedo] {
        let (_, mut records) = readable_secondary_evidence(case);
        let TelemetryRecord::Operational(row) = &mut records[0] else { panic!("operational point") };
        match &mut row.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::ReadableSecondaryRecovery(point))) => {
                verify(point)
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(point))) => {
                verify(&mut point.0)
            }
            _ => panic!("readable secondary recovery point"),
        }
    }
}
